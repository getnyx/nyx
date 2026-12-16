# Review AWS utilization

Use a saved CloudWatch `GetMetricData` response and a resource inventory to
review EC2 activity, provisioned gp3 IOPS, and EC2 Auto Scaling group capacity.
The bundler and Nyx scan run locally with the saved files.

## Prepare the inventory

Group resources by AWS account and region. Use at least 14 complete UTC days,
with `started_at` inclusive and `ended_at` exclusive. For a capture with
one-minute metrics, use a recent 14-day window. The bundler accepts up to 63
days. CloudWatch retains one-minute buckets for 15 days and five-minute
buckets for 63 days. [CloudWatch GetMetricData](https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_GetMetricData.html)

Use `true` when you can confirm that the condition held throughout the
window. Set unknown flags to `null` or omit them. A current resource listing
alone cannot establish that configuration and attachments stayed stable.
Confirm the window includes the workload cycles you need to represent.

An example `inventory.json` for an EC2 instance with basic monitoring follows.

```json
{
  "version": 1,
  "account_id": "123456789012",
  "region": "us-east-1",
  "observation": {
    "started_at": "2026-12-01T00:00:00Z",
    "ended_at": "2026-12-15T00:00:00Z"
  },
  "resources": [
    {
      "kind": "ec2_instance",
      "id": "i-0123456789abcdef0",
      "instance_type": "m7i.large",
      "monitoring_period_seconds": 300,
      "representative": true,
      "configuration_stable": true,
      "continuously_running": true,
      "standalone": true,
      "accelerator_free": true,
      "metric_ids": {
        "cpu_max_percent": "cpu",
        "network_in_sum_bytes": "network_in",
        "network_out_sum_bytes": "network_out"
      }
    }
  ]
}
```

For EC2, `standalone` means the instance is outside an Auto Scaling group or
other orchestrated fleet. Use `monitoring_period_seconds` of `300` for basic
monitoring or `60` for detailed monitoring. For an `ebs_volume` record,
supply `volume_type`, `provisioned_iops`, `attached_instance_id`, and
`continuously_attached` along with `id`, `representative`,
`configuration_stable`, and `metric_ids`. Mark `continuously_attached` true
only for a volume attached to the same single instance throughout the window.

## Export CloudWatch measurements

Create `queries.json` as an array of CloudWatch `MetricDataQuery` entries.
For each inventory `metric_ids` entry, use its value as `Id` in the query.
Use `ReturnData: true` and the metric, statistic, and dimension below in
`MetricStat`. For the first three rows, query with the inventory's EC2
monitoring period. For the remaining rows, query at `60` seconds.
Several volumes attached to the same instance can reference the same instance
metric query ID. Include one query per unique ID.

| Inventory metric key | Namespace and CloudWatch metric | Statistic | Dimension |
|---|---|---|---|
| `cpu_max_percent` | `AWS/EC2` `CPUUtilization` | `Maximum` | `InstanceId` |
| `network_in_sum_bytes` | `AWS/EC2` `NetworkIn` | `Sum` | `InstanceId` |
| `network_out_sum_bytes` | `AWS/EC2` `NetworkOut` | `Sum` | `InstanceId` |
| `iops_average_max` | `AWS/EBS` `VolumeAvgIOPS` | `Maximum` | `VolumeId` |
| `volume_iops_exceeded_max` | `AWS/EBS` `VolumeIOPSExceededCheck` | `Maximum` | `VolumeId` |
| `volume_throughput_exceeded_max` | `AWS/EBS` `VolumeThroughputExceededCheck` | `Maximum` | `VolumeId` |
| `instance_iops_exceeded_max` | `AWS/EC2` `InstanceEBSIOPSExceededCheck` | `Maximum` | Attached `InstanceId` |
| `instance_throughput_exceeded_max` | `AWS/EC2` `InstanceEBSThroughputExceededCheck` | `Maximum` | Attached `InstanceId` |

The volume and instance limit checks depend on metric availability for the
given instance and attachment. [EC2 CloudWatch metrics](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/viewing_metrics_with_cloudwatch.html) · [EBS CloudWatch metrics](https://docs.aws.amazon.com/ebs/latest/userguide/using_cloudwatch_ebs.html)

Use the inventory's account, region, and timestamps when saving the unfiltered
AWS CLI JSON response. The CLI paginates these results by default.

```sh
aws cloudwatch get-metric-data --region us-east-1 \
  --start-time 2026-12-01T00:00:00Z --end-time 2026-12-15T00:00:00Z \
  --metric-data-queries file://queries.json --output json > response.json
```

## Bundle and scan

Run the repository's Python bundler against the saved files.

```sh
python3 tools/aws/bundle-utilization.py inventory.json response.json \
  > estate.aws-utilization.json
nyx scan estate.aws-utilization.json --infrastructure --no-verify --all
```

For raw API pages, pass one wrapped JSON file per page in request order. Each
wrapper contains the original page under `response` and the continuation
token sent for that request under `request_next_token`. The first page uses
`null`. The bundler validates the token chain, sorts metric samples by UTC
bucket, and retains gaps as missing evidence.

Nyx flags an eligible EC2 instance when peak sampled CPU is below 5% and the
busiest UTC day carries fewer than 5,000,000 total inbound and outbound bytes.
For gp3 volumes provisioned above 3,000 IOPS, Nyx flags headroom when the
highest one-minute average is at most 3,000 IOPS and at most half the
provisioned limit. All four exceeded checks must stay at zero. Both findings
require fully observed metric windows and are candidates for review with the
resource owner. [AWS EC2 idle recommendations](https://docs.aws.amazon.com/compute-optimizer/latest/ug/view-idle-recommendations.html) · [Amazon EBS gp3 performance](https://docs.aws.amazon.com/ebs/latest/userguide/general-purpose.html)

## EC2 Auto Scaling groups

Add an `autoscaling_group` record to the same inventory. Set `id` to the Auto
Scaling group name. Supply the stable minimum and maximum instance counts and
the EC2 monitoring period common to the group's instances.

Set `homogeneous_instance_capacity` only for an unweighted group of equivalent
instances that measures capacity in instances. Set `cpu_in_service_only` when
you have verified that the CPU series covers the in-service instances and
excludes pending, terminating, standby, and warm-pool instances throughout
the capture. Check group membership and EC2 monitoring evidence for the window.
The group CPU sample count also needs to match the in-service count per bucket.
[Auto Scaling group metrics](https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-metrics.html) · [EC2 monitoring for Auto Scaling](https://docs.aws.amazon.com/autoscaling/ec2/userguide/enable-as-instance-metrics.html)

```json
{
  "kind": "autoscaling_group",
  "id": "example-web-fleet",
  "min_size": 2,
  "max_size": 6,
  "monitoring_period_seconds": 300,
  "representative": true,
  "configuration_stable": true,
  "homogeneous_instance_capacity": true,
  "cpu_in_service_only": true,
  "metric_ids": {
    "group_min_size": "minimum",
    "group_max_size": "maximum",
    "group_desired_capacity": "desired",
    "group_in_service_instances": "serving",
    "cpu_average_percent": "cpu_average",
    "cpu_max_percent": "cpu_peak",
    "cpu_sample_count": "cpu_samples"
  }
}
```

Use dimension `AutoScalingGroupName` for each query. Enable the group metrics
you need and query at their one-minute resolution. Query CPU at the group's
EC2 monitoring period.

| Inventory metric key | Namespace and CloudWatch metric | Statistic | Period |
|---|---|---|---|
| `group_min_size` | `AWS/AutoScaling` `GroupMinSize` | `Average` | 60 seconds |
| `group_max_size` | `AWS/AutoScaling` `GroupMaxSize` | `Average` | 60 seconds |
| `group_desired_capacity` | `AWS/AutoScaling` `GroupDesiredCapacity` | `Average` | 60 seconds |
| `group_in_service_instances` | `AWS/AutoScaling` `GroupInServiceInstances` | `Average` | 60 seconds |
| `cpu_average_percent` | `AWS/EC2` `CPUUtilization` | `Average` | EC2 monitoring period |
| `cpu_max_percent` | `AWS/EC2` `CPUUtilization` | `Maximum` | EC2 monitoring period |
| `cpu_sample_count` | `AWS/EC2` `CPUUtilization` | `SampleCount` | EC2 monitoring period |

Nyx flags an adjustable minimum of at least two instances for review when
desired and in-service capacity stay at that minimum throughout a complete
representative window and peak sampled CPU stays below 20%. It also reports
at least 60 consecutive minutes at the configured maximum with fleet mean CPU
of at least 80%. Use load, latency, scaling policy, and availability evidence
to decide whether to change either limit.
