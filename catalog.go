package ceremony

import (
	"fmt"
	"regexp"
)

const Format = "spr-ceremony-v1"
const Engine = "gnark-v0.16.4-bn254-mpcsetup"
const Core = "core"
const EddsaRings = "eddsa-rings"
const Large = "batch-4999"

// MaxQueueCircuits bounds parallel workers and record/status checks across
// queued ceremony tracks (41 core, 93 eddsa-rings).
const MaxQueueCircuits = 93

var safeID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,99}$`)

type Spec struct {
	ID      string `json:"id"`
	Track   string `json:"track"`
	Family  string `json:"family"`
	Inputs  uint32 `json:"inputs,omitempty"`
	Outputs uint32 `json:"outputs,omitempty"`
	Height  uint32 `json:"height,omitempty"`
	Batch   uint32 `json:"batch,omitempty"`
}

func IsQueueTrack(track string) bool { return track == Core || track == EddsaRings }

func IsValidTrack(track string) bool { return IsQueueTrack(track) || track == Large }

func TrackSize(track string) int {
	specs, err := Select(track, "")
	if err != nil {
		return 0
	}
	return len(specs)
}

// Catalog is the agreed production scope across core (41), eddsa-rings (93),
// and batch-4999 (1). Combined, core + eddsa-rings cover all 134 shielded-pool
// verifying keys; batch-10 remains excluded.
func Catalog() []Spec {
	shapes := [][2]uint32{{1, 2}, {1, 4}, {1, 8}, {2, 2}, {2, 4}, {1, 16}, {2, 8}, {3, 2}, {3, 4}, {2, 16}, {3, 8}, {4, 2}, {4, 4}, {4, 8}, {5, 2}, {5, 4}, {4, 16}, {5, 8}, {6, 2}, {6, 4}, {5, 16}, {6, 8}, {8, 2}, {8, 4}, {8, 8}, {8, 16}, {12, 2}, {12, 4}, {12, 8}, {16, 2}, {16, 4}, {16, 8}, {24, 2}, {24, 4}, {32, 2}, {40, 2}, {48, 2}, {49, 2}}
	eddsaConfShapes := [][2]uint32{{2, 8}, {2, 16}, {4, 8}, {4, 16}, {8, 8}, {8, 16}, {16, 8}, {16, 16}, {24, 8}, {24, 16}, {48, 8}, {48, 16}}
	authorityShapes := [][2]uint32{{2, 2}, {4, 4}}
	mergeWidths := []uint32{8, 24, 52}
	var out []Spec
	for _, s := range shapes {
		out = append(out, Spec{ID: fmt.Sprintf("transfer_confidential_%d_%d", s[0], s[1]), Track: Core, Family: "transfer-confidential", Inputs: s[0], Outputs: s[1]})
	}
	for _, n := range mergeWidths {
		out = append(out, Spec{ID: fmt.Sprintf("merge_%d_1", n), Track: Core, Family: "merge", Inputs: n, Outputs: 1})
	}
	for _, s := range eddsaConfShapes {
		out = append(out, Spec{ID: fmt.Sprintf("transfer_confidential_eddsa_%d_%d", s[0], s[1]), Track: EddsaRings, Family: "transfer-confidential-eddsa", Inputs: s[0], Outputs: s[1]})
	}
	for _, s := range shapes {
		out = append(out, Spec{ID: fmt.Sprintf("transfer_eddsa_ring_%d_%d", s[0], s[1]), Track: EddsaRings, Family: "transfer-eddsa-ring", Inputs: s[0], Outputs: s[1]})
	}
	for _, s := range shapes {
		out = append(out, Spec{ID: fmt.Sprintf("transfer_ring_%d_%d", s[0], s[1]), Track: EddsaRings, Family: "transfer-ring", Inputs: s[0], Outputs: s[1]})
	}
	for _, s := range authorityShapes {
		out = append(out, Spec{ID: fmt.Sprintf("transfer_ring_authority_%d_%d", s[0], s[1]), Track: EddsaRings, Family: "transfer-ring-authority", Inputs: s[0], Outputs: s[1]})
	}
	for _, n := range mergeWidths {
		out = append(out, Spec{ID: fmt.Sprintf("merge_ring_%d_1", n), Track: EddsaRings, Family: "merge-ring", Inputs: n, Outputs: 1})
	}
	return append(out, Spec{ID: "batch_address-append_40_4999", Track: Large, Family: "address-append", Height: 40, Batch: 4999})
}

func Select(track, id string) ([]Spec, error) {
	if !IsValidTrack(track) {
		return nil, fmt.Errorf("track must be %q, %q or %q", Core, EddsaRings, Large)
	}
	var result []Spec
	for _, s := range Catalog() {
		if s.Track == track && (id == "" || id == s.ID) {
			result = append(result, s)
		}
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("no circuits match track %q and circuit %q", track, id)
	}
	return result, nil
}

func IsCatalogSpec(spec Spec) bool {
	for _, s := range Catalog() {
		if spec == s {
			return true
		}
	}
	return false
}

// QueueTrack returns the single queued ceremony track (core or eddsa) present
// in a manifest. Multi-track test manifests that pair a queue track with
// batch-4999 resolve to their queue track; mixing core and eddsa is rejected.
func (m Manifest) QueueTrack() (string, error) {
	track := ""
	for _, c := range m.Circuits {
		if !IsQueueTrack(c.Spec.Track) {
			continue
		}
		if track == "" {
			track = c.Spec.Track
		} else if track != c.Spec.Track {
			return "", fmt.Errorf("campaign mixes multiple queued tracks")
		}
	}
	if track == "" {
		return "", fmt.Errorf("campaign contains no queued track")
	}
	return track, nil
}
