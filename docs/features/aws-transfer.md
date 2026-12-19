# Review AWS data transfer

Nyx compares planned Terraform routes and reviews saved VPC Flow Logs evidence
under `--infrastructure`. The scan reads the files locally.

## Terraform NAT routing

Save `terraform show -json` output from a Terraform plan with a known final
AWS inventory. Nyx flags a subnet's planned IPv4 default route when it
crosses Availability Zones to a public zonal NAT gateway and the plan also
shows a usable public zonal NAT gateway in the workload's zone and VPC.
The finding identifies the route and alternative. The plan establishes
topology, so use traffic and pricing observations to estimate expense.
[AWS NAT gateway pricing considerations](https://docs.aws.amazon.com/vpc/latest/userguide/nat-gateway-pricing.html) · [Terraform plan format](https://developer.hashicorp.com/terraform/internals/json-format)

```sh
terraform show -json existing.tfplan > network.tfplan.json
nyx scan network.tfplan.json --infrastructure --no-verify --all
```

## Measure traffic that could use a gateway endpoint

Use independently verified evidence for a private workload's same-region S3
or DynamoDB traffic and an available gateway endpoint in the same VPC. The
finding shows request and response bytes recorded at the workload side of a
zonal NAT interface. This counts each leg once and gives the volume to review
for potential NAT processing savings. Billing depends on metered use and the
actual routing change. [AWS zonal NAT flow log examples](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-records-examples.html) · [Gateway endpoint routing](https://docs.aws.amazon.com/vpc/latest/privatelink/gateway-endpoints.html)

### Prepare the inventory

Each inventory covers one AWS account, one region, and at least 14 complete
UTC days. Use whole-day UTC bounds with `Z` timestamps. Use `true` for the
representative, complete, and stable flags only when supported by your
evidence. Flow Logs can miss records, so verify delivery coverage independently
of any `OK` or `NODATA` status you see. [AWS Flow Logs limitations](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-limitations.html)

For each route table and service, record the currently used NAT gateway and
its interface. Use the endpoint's managed IPv4 prefix list for `service_ipv4_cidrs`
and known workload subnet CIDRs for `workload_ipv4_cidrs`. Verify these ranges
throughout the window. AWS service tags identify IP ranges, so corroborate the
workload's same-region service resource and supported API endpoint separately.
Use short, nonsecret evidence identifiers in the `*_evidence_ref` fields.
[AWS Flow Logs fields](https://docs.aws.amazon.com/vpc/latest/userguide/flow-log-records.html) · [Managed prefix lists](https://docs.aws.amazon.com/vpc/latest/userguide/working-with-aws-managed-prefix-lists.html)

Verify that the gateway endpoint route would win for affected service traffic
in every subnet associated with that route table. Review security groups,
network ACLs, endpoint policy, identity permissions, and service resource
policies for those workloads. Mark each eligibility flag only after its
review. Route changes can interrupt existing connections and change the
source addresses presented to the service. [Amazon S3 gateway endpoints](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-s3.html) · [DynamoDB gateway endpoints](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-ddb.html)

```json
{
  "kind": "cloud.aws.transfer",
  "version": 1,
  "account_id": "123456789012",
  "region": "us-east-1",
  "observation": {
    "started_at": "2026-12-01T00:00:00Z",
    "ended_at": "2026-12-15T00:00:00Z",
    "representative": true,
    "complete": true,
    "configuration_stable": true
  },
  "paths": [
    {
      "service": "s3",
      "service_region": "us-east-1",
      "vpc_id": "vpc-0123456789abcdef0",
      "route_table_id": "rtb-0123456789abcdef0",
      "nat_gateway_id": "nat-0123456789abcdef0",
      "nat_interface_id": "eni-0123456789abcdef0",
      "endpoint": {
        "id": "vpce-0123456789abcdef0",
        "vpc_id": "vpc-0123456789abcdef0",
        "region": "us-east-1",
        "service": "s3",
        "type": "gateway",
        "state": "available",
        "prefix_list_id": "pl-0123456789abcdef0",
        "associated": false
      },
      "flow_filter": {
        "nat_private_ipv4": ["10.0.0.20"],
        "workload_ipv4_cidrs": ["10.0.1.0/24"],
        "service_ipv4_cidrs": ["192.0.2.0/24"]
      },
      "traffic": {
        "source": "aws_vpc_flow_logs",
        "counting_point": "zonal_nat_workload_side",
        "evidence_ref": "flow-export-42",
        "service_attribution_evidence_ref": "service-scope-42",
        "complete": true
      },
      "eligibility": {
        "route_evidence_ref": "route-review-42",
        "network_access_evidence_ref": "network-review-42",
        "service_access_evidence_ref": "access-review-42",
        "route_coverage_verified": true,
        "network_access_verified": true,
        "service_access_verified": true
      }
    }
  ]
}
```

The example service IPv4 CIDR is for documentation. Replace it with the actual
managed prefix-list CIDRs for the endpoint under review.

### Bundle and scan

Use saved text or gzip VPC Flow Logs from the named zonal NAT interfaces. Use
the following custom field order.

```text
${version} ${account-id} ${region} ${vpc-id} ${interface-id} ${start} ${end} ${type} ${flow-direction} ${action} ${log-status} ${srcaddr} ${dstaddr} ${pkt-srcaddr} ${pkt-dstaddr} ${pkt-src-aws-service} ${pkt-dst-aws-service} ${protocol} ${srcport} ${dstport} ${bytes}
```

The bundler counts accepted IPv4 HTTPS records when the workload-side NAT
addresses and same-region service CIDRs agree. It carries skipped or
ambiguous records forward as incomplete evidence. Every day needs logged
activity or a `NODATA` record. Bundle exports from a single nonoverlapping
logging scope to avoid duplicate delivery.

```sh
python3 tools/aws/bundle-transfer.py inventory.json nat-flow-logs.txt.gz \
  > network.aws-transfer.json
nyx scan network.aws-transfer.json --infrastructure --no-verify --all
```
