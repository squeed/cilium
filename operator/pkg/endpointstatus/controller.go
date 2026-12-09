package endpointstatus

import (
	"context"
	"fmt"
	"log/slog"
	"sync"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	cilium_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	k8sclient "github.com/cilium/cilium/pkg/k8s/client"
	"github.com/cilium/cilium/pkg/k8s/resource"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/time"
)

// The EndpointStatus controller watches all endpoints and sets
// the OperatorStatus field with known-good validations of
// security-critical settings.
//
// It ensures that
// - the NodeName matches the pod's NodeName
// - the security identity is reasonable for the pod

type endpointStatusController struct {
	log    *slog.Logger
	client k8sclient.Clientset

	endpoints resource.Resource[*cilium_v2.CiliumEndpoint]
	epStore   resource.Store[*cilium_v2.CiliumEndpoint]

	identities resource.Resource[*cilium_v2.CiliumIdentity]
	idStore    resource.Store[*cilium_v2.CiliumIdentity]

	resources map[schema.GroupKind]resourceGetter

	refMU    sync.RWMutex
	ref2CEPs map[referent][]resource.Key
	cep2Refs map[resource.Key]referent

	queue workqueue.TypedRateLimitingInterface[resource.Key]
}

// referent captures the (rare) cases where
// an owner does not have the same namespace+name as
// the owned CiliumEndpoint
type referent struct {
	schema.GroupKind
	types.NamespacedName
}

const (
	minDeleteBackoff = 1 * time.Second
	maxDeleteBackoff = 100 * time.Second
)

func makeEndpointStatusController() *endpointStatusController {
	return &endpointStatusController{
		queue: workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.NewTypedItemExponentialFailureRateLimiter[resource.Key](minDeleteBackoff, maxDeleteBackoff),
			workqueue.TypedRateLimitingQueueConfig[resource.Key]{
				Name: "ciliumendpoint_operator_status",
			}),
		ref2CEPs:  map[referent][]resource.Key{},
		cep2Refs:  map[resource.Key]referent{},
		resources: map[schema.GroupKind]resourceGetter{},
	}
}

func (esc *endpointStatusController) withParams(p endpointStatusControllerParams) {
	esc.log = p.Log
	esc.client = p.Client
	esc.endpoints = p.Endpoints
	esc.identities = p.Identities

	// TODO: watch identities
	// TODO: watch CEPs
}

func (esc *endpointStatusController) withResource(r resourceGetter) {
	esc.resources[r.groupKind()] = r
}

func (esc *endpointStatusController) syncEndpoint(ctx context.Context, key resource.Key) error {
	log := esc.log.With(
		logfields.K8sNamespace, key.Namespace,
		logfields.CEPName, key.Name,
	)

	cep, exists, err := esc.epStore.GetByKey(key)
	if err != nil {
		// should never happen
		esc.log.Warn("BUG: getting CiliumEndpoint from store failed", logfields.Error, err)
		return nil
	}
	if !exists {
		ref := getReferent(cep)
		if ref != nil {
			esc.refMU.Lock()
			delete(esc.referents, *ref)
			esc.refMU.Unlock()
		}
		return nil
	}

	// if this CEP's owner does not have the same name, record this fact

	invalidReason, err := esc.validateCEP(log, cep)
	if err != nil {
		return fmt.Errorf("failed to validate CiliumEndpoint: %w", logfields.Error, err)
	}
	if invalidReason != "" {
		esc.log.Info("CiliumEndpoint did not pass validation", logfields.Reason, invalidReason)
		return nil
	}

	cep = cep.DeepCopy()
	cep.OperatorStatus = cilium_v2.EndpointOperatorStatus{
		ID:       cep.Status.ID,
		NodeName: cep.Status.NodeName,
	}
	// TODO patch

	return nil
}

// setReferent ensures
func (esc *endpointStatusController) setReferent(cep *cilium_v2.CiliumEndpoint) {

}

func getReferent(cep *cilium_v2.CiliumEndpoint) *referent {
	if len(cep.OwnerReferences) != 1 {
		return nil
	}
	ownerRef := cep.OwnerReferences[0]

	// Optimization: when the name is the same, no need to track.
	if ownerRef.Name == cep.Name {
		return nil
	}

	gv, err := schema.ParseGroupVersion(ownerRef.APIVersion)
	if err != nil { //unreachable
		return nil
	}
	gk := schema.GroupKind{Group: gv.Group, Kind: ownerRef.Kind}

	return &referent{
		GroupKind: gk,
		NamespacedName: types.NamespacedName{
			Namespace: cep.Namespace,
			Name:      ownerRef.Name,
		},
	}
}

func (esc *endpointStatusController) referentUpdated(ref referent) {
	esc.refMU.RLock()
	defer esc.refMU.Unlock()
	if ref.Name != "" {
		keys, ok := esc.ref2CEPs[ref]
		if ok {
			for _, key := range keys {
				esc.queue.Add(key)
			}
		}
		esc.queue.Add(resource.Key{Namespace: ref.Namespace, Name: ref.Name})
	} else {
		ceps, err := esc.epStore.ByIndex(cache.NamespaceIndex, ref.Namespace)
		if err != nil {
			// unreachable
			return
		}
		for _, cep := range ceps {
			esc.queue.Add(resource.Key{Namespace: ref.Namespace, Name: ref.Name})
		}
	}
}

func (esc *endpointStatusController) run(ctx context.Context) error {
	var err error
	esc.epStore, err = esc.endpoints.Store(ctx)
	if err != nil {
		return err
	}

	esc.idStore, err = esc.identities.Store(ctx)
	if err != nil {
		return nil
	}

	for gk, g := range esc.resources {
		if err := g.initialize(ctx); err != nil {
			return fmt.Errorf("failed to intialize resource %s: %w", gk, err)
		}
	}

	go func() {
		<-ctx.Done()
		esc.queue.ShutDown()
	}()

	// TODO: parallelize this
	for esc.processNextWorkItem(ctx) {
	}
	return ctx.Err()
}

func (esc *endpointStatusController) processNextWorkItem(ctx context.Context) bool {
	key, quit := esc.queue.Get()
	if quit {
		return false
	}
	defer esc.queue.Done(key)

	err := esc.syncEndpoint(ctx, key)
	if err != nil {
		esc.log.Warn("Error processing CiliumEndpoint, retrying", logfields.K8sNamespace, key.Namespace, logfields.CEPName, key.Name)
		esc.queue.AddRateLimited(key)
	}
	esc.queue.Forget(key)
	return true
}
