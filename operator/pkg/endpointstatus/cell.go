// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpointstatus

import (
	"context"
	"log/slog"

	"github.com/cilium/hive/cell"
	"k8s.io/apimachinery/pkg/runtime/schema"

	cilium_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	k8sclient "github.com/cilium/cilium/pkg/k8s/client"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
)

type endpointStatusControllerParams struct {
	cell.In

	Log    *slog.Logger
	Client k8sclient.Clientset

	Endpoints  resource.Resource[*cilium_v2.CiliumEndpoint]
	Identities resource.Resource[*cilium_v2.CiliumIdentity]
	Namespaces resource.Resource[*slim_corev1.Namespace]
}

type resourceGetter interface {
	validateCEP(cep *cilium_v2.CiliumEndpoint, id *cilium_v2.CiliumIdentity) (string, error)
	groupKind() schema.GroupKind
	initialize(ctx context.Context) error
}
