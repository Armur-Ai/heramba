package evidencegraph

import (
	"io"

	"github.com/Armur-Ai/heramba/internal/assetgraph"
	"github.com/Armur-Ai/heramba/internal/evidence"
)

// The evidence graph's asset/attack-path layer is the existing
// internal/assetgraph (H2-GRAPH-08). Wiring it in means the temporal evidence
// graph can ask "which crown jewels can this observed access reach?" while the
// assetgraph realm separation is preserved verbatim: a Real asset graph is
// defender-only and its structural guarantee (ErrRealGraphExposure) is never
// weakened by this layer.

// AttachAssetGraph installs the asset/attack-path layer. The attached graph
// keeps its realm; the evidence graph never copies it into an adversary-facing
// export except through assetgraph's own fail-closed serializer.
func (eg *Graph) AttachAssetGraph(ag *assetgraph.Graph) {
	eg.mu.Lock()
	defer eg.mu.Unlock()
	eg.assets = ag
	if eg.assetLinks == nil {
		eg.assetLinks = map[evidence.ID]string{}
	}
}

// LinkResourceToAsset maps an evidence-graph resource/service node to a node in
// the asset layer, so attack-path reasoning can start from observed activity.
func (eg *Graph) LinkResourceToAsset(resource evidence.ID, assetID string) {
	eg.mu.Lock()
	defer eg.mu.Unlock()
	if eg.assetLinks == nil {
		eg.assetLinks = map[evidence.ID]string{}
	}
	eg.assetLinks[resource] = assetID
}

// AttackPathFromResource returns the highest-risk route from the asset linked to
// an observed resource toward any crown jewel. It is a defender-side hypothesis
// (never a claim the route was taken), and it runs over whichever realm the
// asset layer holds — the result stays defender-side and is not serialized.
func (eg *Graph) AttackPathFromResource(resource evidence.ID) (assetgraph.AttackPath, bool) {
	eg.mu.RLock()
	defer eg.mu.RUnlock()
	if eg.assets == nil {
		return assetgraph.AttackPath{}, false
	}
	assetID, ok := eg.assetLinks[resource]
	if !ok {
		return assetgraph.AttackPath{}, false
	}
	return eg.assets.BestPathToCrownJewels(assetID)
}

// ExportAdversaryView writes the only adversary-facing projection the evidence
// graph has: the synthetic asset topology. The defender's evidence plane
// (observations, hypotheses, confidences) is never exposed outward, and the
// asset layer is serialized only through assetgraph.WriteAdversaryView, which
// FAILS CLOSED on a Real graph. So exporting can never leak a Real-realm node
// (H2-GRAPH-08): with a Real asset layer attached this returns
// assetgraph.ErrRealGraphExposure and writes nothing.
func (eg *Graph) ExportAdversaryView(w io.Writer) error {
	eg.mu.RLock()
	defer eg.mu.RUnlock()
	if eg.assets == nil {
		// No asset layer: there is nothing an adversary may ever see.
		return nil
	}
	return eg.assets.WriteAdversaryView(w)
}
