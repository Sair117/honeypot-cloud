<#
.SYNOPSIS
Opens the honeypot's Grafana from your laptop, in one command.

.DESCRIPTION
1. Starts the hub's two k3s nodes if they're stopped, and waits for them.
2. Opens a Session Manager tunnel to Grafana (document hp-grafana-tunnel).
3. Opens http://localhost:<port> once Grafana answers.
Grafana is read-only without a login. Ctrl+C closes the tunnel.

The nodes stop themselves 6 hours after they boot. When the team is done,
-Stop stops them now: they cost money while they run.

Needs the AWS CLI v2 and its Session Manager plugin, and a profile that gets
into the hub: teammates use hp-team, as the profile hp-hub
(bootstrap/hub/README.md). See scripts/README.md, "Grafana for the team".
The same as scripts/grafana.sh.

.EXAMPLE
scripts\grafana.ps1 -AwsProfile hp-hub
.EXAMPLE
scripts\grafana.ps1 -AwsProfile hp-hub -Stop
.EXAMPLE
scripts\grafana.ps1 -AwsProfile hp-hub -Port 3001
#>
param(
    # Not -Profile: $PROFILE is a PowerShell variable already.
    [string]$AwsProfile = $env:AWS_PROFILE,
    [ValidateRange(1, 65535)]
    [int]$Port = 3000,
    [switch]$Stop
)

$ErrorActionPreference = 'Stop'
$Region = 'us-east-1'
$Document = 'hp-grafana-tunnel'

$Common = @('--region', $Region)
if ($AwsProfile) { $Common += @('--profile', $AwsProfile) }

# Runs the AWS CLI; stops the script if it fails.
function Invoke-Aws {
    $out = & aws @Common @args
    if ($LASTEXITCODE -ne 0) { throw "aws $($args -join ' ') failed" }
    $out
}

foreach ($tool in 'aws', 'session-manager-plugin') {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "This needs ${tool}: see scripts/README.md, 'Grafana for the team'."
    }
}

function Get-Nodes {
    $json = Invoke-Aws ec2 describe-instances `
        --filters 'Name=tag:Name,Values=hp-k3s-server,hp-k3s-agent' `
        'Name=instance-state-name,Values=pending,running,stopping,stopped' `
        --query 'Reservations[].Instances[].{Name: Tags[?Key==`Name`]|[0].Value, Id: InstanceId, State: State.Name}' `
        --output json
    @(($json -join "`n") | ConvertFrom-Json)
}

$nodes = Get-Nodes
$server = ($nodes | Where-Object Name -EQ 'hp-k3s-server').Id
$ids = @($nodes | ForEach-Object Id)
if (-not $server) { throw 'No hp-k3s-server found. Right profile (the hub, us-east-1)?' }

if ($Stop) {
    Invoke-Aws ec2 stop-instances --instance-ids @ids --output text | Out-Null
    Write-Host "Stopping the nodes: $($ids -join ' ')"
    exit 0
}

# A node that's still stopping has to finish before it can start again.
$stopping = @($nodes | Where-Object State -EQ 'stopping' | ForEach-Object Id)
if ($stopping.Count -gt 0) {
    Write-Host "Waiting for $($stopping -join ' ') to finish stopping..."
    Invoke-Aws ec2 wait instance-stopped --instance-ids @stopping | Out-Null
    $nodes = Get-Nodes
}

$stopped = @($nodes | Where-Object State -EQ 'stopped' | ForEach-Object Id)
if ($stopped.Count -gt 0) {
    Write-Host "Starting the nodes ($($stopped -join ' ')). Grafana is usually up about 4 minutes later."
    Invoke-Aws ec2 start-instances --instance-ids @stopped --output text | Out-Null
}
Invoke-Aws ec2 wait instance-running --instance-ids @ids | Out-Null

Write-Host 'Waiting for Session Manager to reach the server...'
$ping = ''
for ($i = 0; $i -lt 60; $i++) {
    $ping = Invoke-Aws ssm describe-instance-information `
        --filters "Key=InstanceIds,Values=$server" `
        --query 'InstanceInformationList[0].PingStatus' --output text
    if ($ping -eq 'Online') { break }
    Start-Sleep -Seconds 5
}
if ($ping -ne 'Online') { throw "The server isn't online in Session Manager after 5 minutes." }

# Is something on this computer already listening on the port?
$client = New-Object System.Net.Sockets.TcpClient
try {
    $client.Connect('127.0.0.1', $Port)
    throw "Something on this computer already uses port $Port. Try -Port 3001."
}
catch [System.Net.Sockets.SocketException] { }
finally { $client.Close() }

# The Grafana-only document, once infra/live/hub/k3s has made it. Before
# that, admins fall back to AWS's own port forwarding (hp-team can't).
# (Windows PowerShell 5.1 turns a redirected native error into a stopping
# error, so relax that for this one call.)
$ErrorActionPreference = 'Continue'
& aws @Common ssm describe-document --name $Document *> $null
$haveDocument = $LASTEXITCODE -eq 0
$ErrorActionPreference = 'Stop'
if ($haveDocument) {
    $tunnel = @('--document-name', $Document, '--parameters', "localPortNumber=$Port")
}
else {
    $tunnel = @('--document-name', 'AWS-StartPortForwardingSession',
        '--parameters', "portNumber=30300,localPortNumber=$Port")
}

$url = "http://localhost:$Port"

# In the background: wait until Grafana answers through the tunnel (its pods
# start about 3.5 minutes after a boot), then open the browser.
$opener = Start-Job -ArgumentList $url -ScriptBlock {
    param($url)
    for ($i = 0; $i -lt 150; $i++) {
        try {
            Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 "$url/api/health" | Out-Null
            Start-Process $url
            return "Grafana is ready: $url (read-only; Ctrl+C closes the tunnel)"
        }
        catch { Start-Sleep -Seconds 4 }
    }
    "Grafana didn't answer within 10 minutes; see infra/live/hub/k3s/README.md."
}

try {
    # In the foreground, so Ctrl+C reaches the Session Manager plugin and it
    # closes the session properly. The browser opens on its own once Grafana
    # answers.
    Write-Host "Opening the tunnel to $server. The browser opens when Grafana is ready."
    & aws @Common ssm start-session --target $server @tunnel
}
finally {
    Receive-Job $opener -ErrorAction SilentlyContinue | Write-Host
    Remove-Job $opener -Force -ErrorAction SilentlyContinue
}
