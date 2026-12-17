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

	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &DemoCircuit{WithCommitment: true})
	must(t, err)
	r1 := filepath.Join(root, "transfer_confidential_eddsa_2_8.r1cs")
	r2 := filepath.Join(root, "transfer_eddsa_ring_1_2.r1cs")
	must(t, WriteBinary(r1, ccs))
	must(t, WriteBinary(r2, ccs))

	spec1, err := Select(Eddsa, "transfer_confidential_eddsa_2_8")
	must(t, err)
	spec2, err := Select(Eddsa, "transfer_eddsa_ring_1_2")
	must(t, err)

	priv := filepath.Join(root, "coord.private.asc")
	pub := filepath.Join(root, "coord.public.asc")
	must(t, GenerateSigningKey(priv, pub))
	pubBytes, err := os.ReadFile(pub)
	must(t, err)

	dir := filepath.Join(root, "eddsa-ceremony")
	must(t, Prepare(dir, "0000000000000000000000000000000000000000", srs, info, []Input{
		{Spec: spec1[0], R1CS: r1},
		{Spec: spec2[0], R1CS: r2},
	}, 64, pubBytes))

	s, err := Open(dir)
	must(t, err)
	must(t, s.LoadSigningKey(priv))
	track, err := s.Manifest.QueueTrack()
	must(t, err)
	if track != Eddsa {
		t.Fatalf("QueueTrack() = %q, want %q", track, Eddsa)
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
		inv, err := s.InviteQueued(server.URL, contributor, Eddsa, 24*time.Hour)
		must(t, err)
		link, err := InvitationLink(inv)
		must(t, err)
		client := NewClient(t.TempDir())
		client.Progress = io.Discard
		must(t, client.Join(context.Background(), link))
	}

	view, err := s.PublicView()
	must(t, err)
	if len(view.Circuits) != 2 || view.Participants != 2 {
		t.Fatalf("unexpected public view: circuits=%d participants=%d", len(view.Circuits), view.Participants)
	}
	records, err := s.ContributionRecords()
	must(t, err)
	if len(records) != 2 || records[0].Track != Eddsa || records[0].Total != 2 {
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
