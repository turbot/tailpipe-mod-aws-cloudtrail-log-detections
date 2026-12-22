# Direction: turbot/tailpipe-mod-aws-cloudtrail-log-detections

## What this product is
A Powerpipe mod, listed on the Powerpipe hub, with detections and dashboards for AWS CloudTrail logs that Tailpipe collects with its AWS plugin.
- Promised today: the detections in the `cloudtrail_log_detections` benchmark (by service: CloudFront, CloudTrail, CloudWatch, CodeBuild, Config, EBS, EC2, EFS, EventBridge, GuardDuty, IAM, KMS, Lambda, RDS, Route 53, S3, SES, SNS, SQS, SSM, VPC and WAF), the `mitre_attack_v161` benchmark that groups them, the activity dashboard, the root user activity report, and the `database` variable.
- Each detection is one SQL query over Tailpipe's `aws_cloudtrail_log` table, and returns the log rows that match.
- A fault: a detection, benchmark or dashboard that an earlier release or the docs promise does not load, fails, or returns wrong rows for log lines it should match or should not match. A feature: a new detection, benchmark, dashboard or variable, however it is worded.
- This repo's code: the mod's `.pp` files, its docs and images, and its CI. The `aws_cloudtrail_log` table and its columns are in turbot/tailpipe-plugin-aws; Powerpipe and Tailpipe are elsewhere.

## Principles
- A detection says what it finds and why it matters, in its title, description and docs, so a person who sees a match knows what to do next.
- A detection matches what it names and as little else as possible: a precise pattern is better than a broad one that floods the results.
- The mod works with the released Powerpipe, Tailpipe and AWS plugin, never only with a development build.
- Names stay stable: a user's saved command, or link to a benchmark or detection, keeps working.

## Not what we're building
- Log collection, or a change to the table's columns: that is the AWS plugin.
- Alerts, schedules or notifications: Powerpipe and Flowpipe do that.

## Patches we don't want
- A detection made quieter by dropping a case it should match, where the fix is a more precise pattern.
- A renamed benchmark, detection, dashboard or variable that an owner did not ask for.

## Areas
detections, benchmarks, dashboards, variables, docs, CI

## Running issues
- **Adding or removing a top-level benchmark or a variable waits for an owner.** Top-level benchmarks are the ones no
  other benchmark lists as a child: today `cloudtrail_log_detections` and `mitre_attack_v161`. A variable is a
  `variable` block, today only `database`. It waits whoever raised the issue, and an owner's go, or taking the hold off,
  lets it run as written. A detection added to, changed in or removed from an existing benchmark passes.
- **Model.** Choose Opus for a new detection or a change to what a detection matches. Choose Sonnet for the rest: docs, titles and descriptions, a fix with a clear cause, and CI.
