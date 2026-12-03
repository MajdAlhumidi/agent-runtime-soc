# Isolating agent egress

The agent connects to the SOC gateway over its private network and presents only
its own SOC token and session ID. The SOC sends approved outbound requests to
its configured HTTPS model and catalogue endpoints. Provision upstream
references and values on the SOC host. See the
[credential brokering guide](../docs/credential-brokering.md).

## Docker Compose

Use Docker Engine 28 or newer and run Compose from the repository root. The
[`compose.agent-egress.yaml`](compose.agent-egress.yaml) overlay gives the agent
one internal IPv4 bridge and connects the SOC to a separate upstream bridge.
Isolated bridge gateway mode leaves the agent bridge without an address on the
host. Only the SOC uses the upstream bridge. The host's existing loopback
publication is for operators. [Docker gateway modes](https://docs.docker.com/engine/network/port-publishing/#gateway-modes)
[Engine 28 compatibility](https://docs.docker.com/engine/release-notes/28/)

Set `SOC_AGENT_IMAGE` to a trusted, preferably digest-pinned agent image. Use
an HTTP client that reads `SOC_AGENT_TOKEN_FILE`, sends `Authorization: Bearer`
with that credential, and uses `SOC_BASE_URL` and `SOC_SESSION_ID`. Set
`SOC_AGENT_SESSION_ID` to its provisioned session. Set `SOC_AGENT_TOKEN_PATH`
to the absolute path of the agent's token file outside the source and build
directories. Give only the deployment operator and container identity
`10002:10002` the file access they need. Compose file-backed secrets preserve
host file permissions. The token path and session ID may be supplied as Compose
variables. Avoid putting the token itself in Compose variables.
[Compose secrets](https://docs.docker.com/compose/how-tos/use-secrets/)

```sh
docker compose -f compose.yaml -f deploy/compose.agent-egress.yaml config --quiet
docker compose -f compose.yaml -f deploy/compose.agent-egress.yaml up --build -d
```

The fixed agent-side SOC address is `172.30.76.2`. If the subnet overlaps with
your infrastructure, update the subnet, SOC address, and agent host mapping
together. Keep this as a two-member agent bridge. Give additional agents their
own SOC credentials and use separate internal bridges for separate trust
boundaries. The image must run with a non-root UID/GID, a read-only root
filesystem and the bounded
`/tmp`. The shipped loopback-only demo, SDK, and MCP stdio launcher still use
their loopback contract. An isolated workload can call the protected HTTP
path directly with its HTTP client.

Verify the agent can reach `http://soc:8765/health` and perform its own scoped
operation. Test that it cannot connect to a separate, operator-controlled
test peer, a host service, or an outside DNS resolver. Check both hostname and
numeric destination cases. Check membership with
`docker compose -f compose.yaml -f deploy/compose.agent-egress.yaml ps` and
`docker network inspect` on the two project bridges.

## Linux process isolation with nftables

[`agent-egress.nft`](agent-egress.nft) is a template for an agent running under a
dedicated unprivileged UID in the Linux network namespace where the rule is
installed. Replace the example UID, IPv4 destination, and port with the
authorized SOC listener. The destination in the file is a documentation
address. The inet output chain allows the UID to reach only that TCP endpoint
and drops other IPv4 and IPv6 traffic from sockets it owns. It matches the
originating socket UID, so the process supervisor must start the agent and its
helpers as that UID without inherited external sockets or privileged helpers.
Separate Docker forwarded traffic uses the Compose or another host network
control. [nftables socket metadata and hooks](https://www.netfilter.org/projects/nftables/manpage.html)

Check the reviewed file before loading it on a staging host.

```sh
sudo nft --check --file deploy/agent-egress.nft
```

Load it in a single `nft --file` transaction from the host's managed firewall
configuration before starting the agent. Test under the real service UID with
the positive SOC call and controlled negative sockets for UDP/DNS, IPv4 and
IPv6. The `soc_agent_egress` counters distinguish matching traffic without
logging payloads.

## Kubernetes

[`agent-networkpolicy.yaml`](agent-networkpolicy.yaml) creates a dedicated
`soc-agents` namespace with restricted Pod Security Admission, isolates all
pods in both directions and allows pods labeled `app.kubernetes.io/name=soc-agent`
to connect to SOC pods on TCP 8765. Run the SOC in namespace `soc-system` and
label its pods `app.kubernetes.io/name=agent-runtime-soc`. Only trusted
deployment operators should be able to create or relabel workloads and
policies. Apply the network controls before releasing agent pods, with a CNI
that enforces NetworkPolicy.

Use a private ClusterIP service that targets those SOC pods. Avoid ordinary DNS
egress. For example, inject the SOC endpoint using the assigned Service IP and
an explicit `Host` header matching `SOC_TRUSTED_GATEWAY_HOST` on the SOC, or use
`hostAliases` to resolve that trusted name to the Service IP. Check that your
CNI enforces the intended destination with your service data path and verify
both positive connectivity and negative access from a real agent pod.
Enforce access to node-local and metadata services separately. The Kubernetes
NetworkPolicy model allows traffic to the node hosting the pod, and enforcement
for host networking and Service NAT depends on the CNI. [Kubernetes NetworkPolicy prerequisites and behavior](https://kubernetes.io/docs/concepts/services-networking/network-policies/)

Disable automatic service-account token mounting in agent pods
(`automountServiceAccountToken: false`) and keep agent workloads unprivileged.
Provision only the agent's SOC credential to the agent pod. Provision model and
catalogue secret references in the trusted SOC deployment.
[Kubernetes service-account token settings](https://kubernetes.io/docs/concepts/security/service-accounts/#opt-out-of-api-credential-automounting)

## Limits

A provider credential held by an agent can be used outside the SOC when an
alternate network path exists. An alternate path also lets an agent reach
services that accept unauthenticated traffic. Managed egress covers the
topology you deploy and verify. Host networking, writable container-runtime sockets, permissive
additional NetworkPolicies, accessible forwarding proxies and privileged host
or cluster actors can defeat workload isolation. Keep those paths outside the
agent's authority. The templates provide network boundaries. Use trusted
transport with TLS across shared or cross-host networks, and restrict the
SOC's own egress to the operator-approved HTTPS providers.
