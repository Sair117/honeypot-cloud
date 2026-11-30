# infra/modules/ssm-default-host

Turns on SSM **Default Host Management Configuration** (DHMC) for one
account, in the regions you list. Owner: Member 3 (@Sair117).

**What it does:** the SSM agent on every EC2 instance there registers with
Systems Manager using this module's role (`hp-ssm-default-host`, with AWS's
`AmazonSSMManagedEC2InstanceDefaultPolicy`), not the instance's own role.
Admins then get a shell through Session Manager, with no SSH port.

**Why:** the instance roles never need `AmazonSSMManagedInstanceCore`, which
can read all of Parameter Store (plan.md, Security controls: Credentials).

| Input | What |
|---|---|
| `regions` | Where to turn it on: `us-east-1`, `eu-west-1`, `ap-south-1` |

Used by `infra/live/hub/platform` (us-east-1) and
`infra/live/spoke-b/platform` (us-east-1, eu-west-1). Account C's
`infra/live/spoke-c/platform` (ap-south-1) gets it once C is bootstrapped.

## Rules for instance roles

- **Never allow `ssm:UpdateInstanceInformation` in an instance role**
  (`hp-sensor-*`, the k3s nodes). The agent tries the instance's own role
  first, and **only falls back to DHMC if that role can't do this**. One
  `ssm:*` in an instance role, and that instance drops out of Session Manager
  (AWS docs: "Managing EC2 instances automatically with Default Host
  Management Configuration", Prerequisites).
- **Reading the instance's own secrets is fine.** A sensor's
  `ssm:GetParameters` on its own `/hp/sensor/<code>/*` (ADR-0004, PR #16)
  doesn't stop DHMC: only `ssm:UpdateInstanceInformation` does. Grant
  exactly that read on that path, never `ssm:*`.
- **The instance must require IMDSv2** (`http_tokens = "required"`), and run
  SSM agent 3.2.582 or later. Amazon Linux 2023 ships a newer agent.
- **Port 443 out** must reach the SSM endpoints. The sensor's security group
  already allows it.
- **Allow up to 30 minutes** after DHMC is first turned on before instances
  show up. New instances after that register in a minute or two.

## Checks

```sh
terraform init -backend=false
terraform validate
terraform test        # input validation, with a mocked AWS provider
```
