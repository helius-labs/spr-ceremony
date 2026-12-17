#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd "$(dirname "$0")/.." && pwd)"
zolana_dir="$(cd "${1:?usage: scripts/test-zolana.sh /path/to/zolana}" && pwd)"
tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT
mkdir -p "$tmp_dir/witnesses"

track="${SPR_TRACK:-core}"

# Filter existing fixture exporters using Go's overlay support. The Zolana
# checkout is never edited, and excluded ring circuits are not generated.
python3 - "$zolana_dir" "$tmp_dir" "$track" <<'PY'
import json, pathlib, sys, os
root, out, track = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
base = root / 'prover/server/circuits'
if track == 'core':
    changes = [
        (base / 'spp_transaction/shared/aeglos_fixture_test.go',
         'for _, shape := range protocol.SupportedShapes {',
         'for _, shape := range protocol.SupportedShapes {\nif shape.NInputs != 1 || shape.NOutputs != 2 { continue }'),
        (base / 'spp_merge/aeglos_fixture_test.go',
         'for _, inputs := range mergeshared.SupportedInputCounts {',
         'for _, inputs := range mergeshared.SupportedInputCounts {\nif inputs != 8 { continue }'),
    ]
    replacements = {}
    for i, (path, old, new) in enumerate(changes):
        text = path.read_text()
        if text.count(old) != 1:
            raise SystemExit(f'fixture exporter changed: {path}')
        if os.getenv('SPR_CORE_ALL') != '1':
            text = text.replace(old, new)
        if i == 0:
            old = 'for _, family := range []string{"transfer_ring", "transfer_confidential", "transfer_eddsa_ring", "transfer_ring_authority"} {'
            if text.count(old) != 1:
                raise SystemExit('transfer fixture families changed')
            text = text.replace(old, 'for _, family := range []string{"transfer_confidential"} {')
        else:
            text = text.replace('for _, ring := range []bool{false, true} {', 'for _, ring := range []bool{false} {')
        target = out / f'fixture-{i}_test.go'
        target.write_text(text)
        replacements[str(path)] = str(target)
elif track == 'eddsa':
    path = base / 'spp_transaction/shared/aeglos_fixture_test.go'
    text = path.read_text()
    old_shapes = 'for _, shape := range protocol.SupportedShapes {'
    old_fams = 'for _, family := range []string{"transfer_ring", "transfer_confidential", "transfer_eddsa_ring", "transfer_ring_authority"} {'
    if text.count(old_shapes) != 1 or text.count(old_fams) != 1:
        raise SystemExit(f'fixture exporter changed: {path}')
    if os.getenv('SPR_CORE_ALL') != '1':
        text = text.replace(old_shapes, old_shapes + '\nif shape.NInputs != 1 || shape.NOutputs != 2 { continue }')
    text = text.replace(old_fams, 'for _, family := range []string{"transfer_eddsa_ring"} {')
    conf_filter = '' if os.getenv('SPR_CORE_ALL') == '1' else '\n\t\tif shape.NInputs != 2 || shape.NOutputs != 8 { continue }'
    conf_loop = f'''
	for _, shape := range protocol.ConfidentialEddsaShapes {{{conf_filter}
		name := fmt.Sprintf("transfer_confidential_eddsa_%d_%d.key", shape.NInputs, shape.NOutputs)
		if _, ok := manifest.Keys[name]; !ok {{
			continue
		}}
		for variant := range 2 {{
			owner := hiddenOwnerKey(byte(0x91 + variant))
			assignment := relayedConfidentialEddsaAssignment(t, shape, owner)
			assignment.BlindingSeed = big.NewInt(int64(800 + variant))
			rebuildAfterOwnerChange(t, assignment)
			authorization := authorizeConfidentialEddsa(t, assignment, owner, owner)
			circuit := asDefaultRingConfidentialInCircuitEddsa(assignment, authorization)
			circuit.Shape = assignment.Shape
			aeglosfixture.Write(t, name, variant, circuit)
		}}
	}}
}}
'''
    idx = text.rfind('}')
    if idx < 0:
        raise SystemExit('unexpected fixture file layout')
    text = text[:idx] + conf_loop
    target = out / 'fixture-eddsa_test.go'
    target.write_text(text)
    replacements = {str(path): str(target)}
else:
    raise SystemExit(f'unsupported SPR_TRACK: {track}')
(out / 'overlay.json').write_text(json.dumps({'Replace': replacements}))
PY

if [[ "$track" == "eddsa" ]]; then
    AEGLOS_FIXTURES="$tmp_dir/witnesses" go -C "$zolana_dir/prover/server" test \
        -overlay "$tmp_dir/overlay.json" \
        ./circuits/spp_transaction/shared \
        -run '^TestExportAeglosTransferFixtures$' -count=1
else
    AEGLOS_FIXTURES="$tmp_dir/witnesses" go -C "$zolana_dir/prover/server" test \
        -overlay "$tmp_dir/overlay.json" \
        ./circuits/spp_transaction/shared ./circuits/spp_merge \
        -run '^TestExportAeglos(Transfer|Merge)Fixtures$' -count=1
fi

cd "$repo_dir"
go build -o spr-ceremony ./cmd/spr-ceremony
if [[ -z "${SPR_TEST_SRS:-}" ]]; then
    export SPR_TEST_SRS="$tmp_dir/rehearsal.srs"
    power=18
    if [[ "${SPR_CORE_ALL:-}" == 1 ]]; then power=21; fi
    ./spr-ceremony test-srs --power "$power" --out "$SPR_TEST_SRS"
fi
cp "$repo_dir/adapters/zolana/go.mod" "$tmp_dir/go.mod"
cd "$repo_dir/adapters/zolana"
go mod edit -modfile "$tmp_dir/go.mod" \
    -replace "github.com/helius-labs/zolana/prover/server=$zolana_dir/prover/server" \
    -replace "github.com/helius-labs/spr-ceremony=$repo_dir"
go mod tidy -modfile "$tmp_dir/go.mod"
SPR_TRACK="$track" SPR_WITNESSES="$tmp_dir/witnesses" SPR_SOURCE_REVISION="$(git -C "$zolana_dir" rev-parse HEAD)" go test -modfile "$tmp_dir/go.mod" \
    -run "${SPR_TEST_RUN:-^TestZolanaRoundTrip$}" -v -count=1 \
    -parallel "${SPR_PARALLEL:-4}" -timeout "${SPR_TIMEOUT:-24h}" .
