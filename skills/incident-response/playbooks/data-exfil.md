# Playbook: data exfiltration

Plan type: `data-exfil`. The goal is to know, with evidence, what data left, whose it was, and when. That drives the notification decision, which counsel makes.

## Find the channels

- **Web/API enumeration:** `enum` findings. Each 2xx on an enumerated route is one record (`web-records-scope`). The ARTEX South Korea campaign took personal information on about 67,000 people this way (FBI).
- **Cloud storage:** bulk `GetObject` (`aws-s3-mass-read`; needs data events or S3 server access logs), replication rules, presigned URLs, snapshot or AMI sharing (`ModifySnapshotAttribute`), and new large volumes for staging. In GCP: bulk `storage.objects.get` (`gcp-gcs-mass-read`; needs Data Access logs), BigQuery and Cloud SQL exports, and buckets made public (`gcp-data-scope`).
- **Secret stores and databases:** `aws-secret-burst`, Key Vault `SecretGet` bursts, DB dumps through SQLi, and database audit logs.
- **Mail:** mailbox reads by a compromised app or user (`MailItemsAccessed`), and forwarding rules (`az-mail-hunt`).
- **Egress from hosts:** outbound HTTPS carrying structured data to unexpected destinations. Rotating webhook.site endpoints appeared in ARTEX intrusions. Also rclone, MEGA and cloud-storage uploads.

## Contain

Block the channel: the route, the bucket policy, the principal, the egress destination or the forwarding rule. Preserve the logs that prove volume before anything rolls over.

## Quantify

For each channel, record the data types (PII fields, credentials, financial, health, customer confidential), the record count or bytes, the affected individuals or customers and their jurisdictions, and the time window. Log the numbers with `IR log --kind evidence`. Counsel needs them for `any-regulators` and `any-customers`.

Unknown isn't zero. If logging wasn't on for a channel, say "unknown" and why. Don't write "none found".
