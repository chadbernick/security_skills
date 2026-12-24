# Playbook: cryptomining

Plan type: `cryptomining`. It pulls in the credential-compromise steps. Cryptomining is the one incident where cost comes before on-box evidence: mining fleets can burn thousands of dollars an hour. It is also almost never the whole story. Someone had a credential that could launch compute. Sources: aws-samples `ai-irp-cryptomining`, Google's *Mitigate cryptocurrency mining attacks* and *Respond to abuse notifications*.

## Triage

| Signal | Priority |
| --- | --- |
| Hundreds of instances across regions, or a GPU fleet | P1 (cost emergency) |
| GuardDuty `CryptoCurrency:*` finding, an SCC cryptomining finding, or a Google abuse notice | P2 |
| A cost-anomaly alert with mining suspected | P2 |
| A single instance, caught quickly | P3 |

The sweep's `aws-mining-pattern` finding (launches in three or more regions, or GPU instances) points here.

**Decide which case this is before terminating anything:**
- **Attacker-launched instances running only miners.** Terminate them. The evidence that matters (who launched them, with which credential, from where) is in CloudTrail or the audit log, not on the instance.
- **A legitimate instance with a miner on it.** This is a host compromise. Isolate it and preserve it (`aws-isolate-ec2`, `gcp-isolate-vm`) and run the malware or web-compromise playbook.
- **Mining plus data access, lateral movement, or new IAM users and roles.** The credential compromise is the incident. Contain the credential first, then deal with the miners.

## Contain

1. Find every miner in every region or zone (`aws-miners-find`). Attackers launch everywhere at once and favour GPU and compute-optimized types.
2. Terminate attacker-launched miners after confirming each batch of IDs by launch time and launcher (`aws-miners-terminate`, `gcp-miners-stop`). This is irreversible, so get a named approver.
3. Contain the credential that launched them (credential-compromise playbook). If it can't be found fast, use an SCP or org policy to stop new compute in the affected account or project.

## Eradicate

Remove what relaunches miners: attacker Auto Scaling groups, launch templates, spot fleet requests, EventBridge rules, ECS tasks, Lambda functions, and in GCP managed instance groups and Cloud Scheduler jobs (`aws-miners-persistence`, `gcp-remove-persistence`). Then rotate everything the credential could reach.

## Recover

- Quantify the unauthorized spend and ask the provider for a cost adjustment (`aws-cost-relief`). AWS may credit confirmed unauthorized usage. In Google Cloud, submit the appeal for suspended resources after remediation.
- Set budget and cost-anomaly alerts. Tag the projects or accounts where high-performance compute is expected, so a mining spike stands out from real work.
