package ceremony

import (
	"context"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEddsaTrackEndToEndLifecycle(t *testing.T) {
	root := t.TempDir()
	srs := filepath.Join(root, "test.srs")
	must(t, TestSRS(srs, 6))
	var info SRSInfo
	must(t, ReadJSON(srs+".json", &info))

	ccsCommit, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &DemoCircuit{WithCommitment: true})
	must(t, err)
	ccsPlain, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &DemoCircuit{WithCommitment: false})
	must(t, err)
	r1 := filepath.Join(root, "transfer_confidential_eddsa_2_8.r1cs")
	r2 := filepath.Join(root, "transfer_ring_1_2.r1cs")
	r3 := filepath.Join(root, "merge_ring_8_1.r1cs")
	must(t, WriteBinary(r1, ccsCommit))
	must(t, WriteBinary(r2, ccsPlain))
	must(t, WriteBinary(r3, ccsPlain))

	spec1, err := Select(EddsaRings, "transfer_confidential_eddsa_2_8")
	must(t, err)
	spec2, err := Select(EddsaRings, "transfer_ring_1_2")
	must(t, err)
	spec3, err := Select(EddsaRings, "merge_ring_8_1")
	must(t, err)

	priv := filepath.Join(root, "coord.private.asc")
	pub := filepath.Join(root, "coord.public.asc")
	must(t, GenerateSigningKey(priv, pub))
	pubBytes, err := os.ReadFile(pub)
	must(t, err)

	dir := filepath.Join(root, "eddsa-rings-ceremony")
	must(t, Prepare(dir, "0000000000000000000000000000000000000000", srs, info, []Input{
		{Spec: spec1[0], R1CS: r1},
		{Spec: spec2[0], R1CS: r2},
		{Spec: spec3[0], R1CS: r3},
	}, 64, pubBytes))

	s, err := Open(dir)
	must(t, err)
	must(t, s.LoadSigningKey(priv))
	track, err := s.Manifest.QueueTrack()
	must(t, err)
	if track != EddsaRings {
		t.Fatalf("QueueTrack() = %q, want %q", track, EddsaRings)
	}

	cp, _, err := s.checkpoint()
	must(t, err)
	cp.Lifecycle.Phase = "prepared"
	ref, err := s.putJSON(cp)
	must(t, err)
	must(t, WriteJSON(filepath.Join(s.Dir, "checkpoint.json"), ref))

	now := time.Now().UTC().Truncate(time.Second)
	s.now = func() time.Time { return now }
	plan, proof := testBeacon(t, now.Add(2*time.Hour))
	_, err = s.OpenCeremony(plan)
	must(t, err)

	server := httptest.NewServer(s.Handler())
	defer server.Close()
	admin, err := s.AdminHandler("http://127.0.0.1:8081", server.URL)
	must(t, err)
	adminServer := httptest.NewServer(admin)
	defer adminServer.Close()

	// Exercise AdminHandler status + invite over HTTP for an eddsa campaign.
	status, err := s.adminStatus()
	must(t, err)
	_ = status

	for _, contributor := range []string{"alice", "bob"} {
		inv, err := s.InviteQueued(server.URL, contributor, EddsaRings, 24*time.Hour)
		must(t, err)
		link, err := InvitationLink(inv)
		must(t, err)
		client := NewClient(t.TempDir())
		client.Progress = io.Discard
		must(t, client.Join(context.Background(), link))
	}

	view, err := s.PublicView()
	must(t, err)
	if len(view.Circuits) != 3 || view.Participants != 2 {
		t.Fatalf("unexpected public view: circuits=%d participants=%d", len(view.Circuits), view.Participants)
	}
	records, err := s.ContributionRecords()
	must(t, err)
	if len(records) != 2 || records[0].Track != EddsaRings || records[0].Total != 3 {
		t.Fatalf("unexpected contribution records: %+v", records)
	}
	must(t, SaveContributionRecords(t.TempDir(), records))

	_, err = s.CloseCeremony()
	must(t, err)
	now = plan.RoundTime.Add(time.Second)
	exportDir := filepath.Join(root, "export")
	_, err = s.FinalizeWithOptions(exportDir, proof, 64, AuditOptions{Workers: 2, Progress: io.Discard})
	must(t, err)
	must(t, s.VerifyExportWithOptions(exportDir, 64, AuditOptions{Workers: 2, Progress: io.Discard}))

	_, cpRef, err := s.Lifecycle()
	must(t, err)
	_, _, err = AuditPublic(context.Background(), server.URL, t.TempDir(), s.ManifestArtifact.SHA256, cpRef.SHA256, 64, AuditOptions{Workers: 2, Progress: io.Discard})
	must(t, err)
}
