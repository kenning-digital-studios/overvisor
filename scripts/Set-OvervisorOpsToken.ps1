#Requires -Version 7.2
# SPDX-License-Identifier: AGPL-3.0-or-later

<#
.SYNOPSIS
    Creates overvisor's Proxmox write identity (ACT-01) on one cluster: roles, user, ACLs, token; stores the secret
    on the docker host (and, if asked, in 1Password), checks the token's effective privileges and prints the clusters.json fragment (CLU-01).

.DESCRIPTION
    Run it on an administrator's computer (PowerShell 7.2 or later; scripts/overvisor-token.sh is the same for bash).
    It uses:
      ssh <PveHost>       a node of the cluster, as root: pveum / pvesh
      ssh <DockerHost>    the host that runs overvisor, sudo -n: writes the token file
      op                  only with -SecretStore OnePassword: the 1Password CLI, signed in as you (desktop app)

    Per cluster (-ClusterId, a slug: [a-z][a-z0-9-]{1,30}):
      any <cid>          <BaseDir>/pve/<cid>/ops-token (directory 10098:10098 0750, created if missing), container path
                         /run/secrets/pve/<cid>/ops-token, 1Password item overvisor-pve-ops-token-<cid>
      -DefaultCluster    <BaseDir>/pve/ops-token, container path /run/secrets/pve_ops_token, 1Password item
                         overvisor-pve-ops-token
      The file is always 10098:10098 0400, no newline.

    Steps (each one reads first and changes only what differs; a second run changes nothing):
      1. Roles OvervisorOps, OvervisorCluster and OvervisorIsoAdmin, set to exactly the lists in
         docs/PVE-PRIVILEGES.md. With -NodeConfig also OvervisorNode (Sys.Modify), on /nodes; with -SdnConfig
         also OvervisorSdn (SDN.Allocate), on /sdn.
      2. User overvisor-ops@pve (no password) and its ACLs; ACL lines for it that are not in the plan are removed.
      3. Token overvisor-ops@pve!console (privsep 1) with the same ACLs. If the token exists and the docker host file does
         too (with -SecretStore OnePassword: and the item holds the same secret, by sha256), nothing is minted. Otherwise the token is (re)minted and the
         secret goes to the docker host (base64 over stdin) and, with OnePassword, to the item (JSON over stdin), both
         verified by sha256.
         If anything fails after minting, the token is removed again and the script says so.
      4. Prints the token's effective privileges (names only) and PASS/FAIL against the expected list.
      5. Prints the ops_token_id / ops_token_file fragment for that cluster's entry in /etc/overvisor/clusters.json
         (never the secret).

    The secret is never on a command line, never printed and never written anywhere but its two destinations.

    -NodeConfig, off by default: also the role OvervisorNode (Sys.Modify) on /nodes, so that admins can change the network of
    the nodes (node_config in clusters.json). Whoever stole the ops token could then change more on a node than the network:
    docs/PVE-PRIVILEGES.md. A later run without -NodeConfig takes it away again, and says so.

    -SdnConfig, off by default: also the role OvervisorSdn (SDN.Allocate) on /sdn, so that admins can change zones, VNets and
    subnets and apply them on every node (sdn_config in clusters.json). A later run without -SdnConfig takes it away again, and
    says so. It does not depend on -NodeConfig.

    -DryRun runs every read and check against the real hosts and changes nothing; it prints what it would do.

    Before any change (-DryRun too) /etc/overvisor and /etc/overvisor/pve must be root's and writable by root only
    (CLU-01 X2), and the host's /cluster/status cluster-id is checked against every cluster-id recorded on the docker host
    (/etc/overvisor/pve/.records/<cid>/cluster-id, the default cluster too; records in the old places are read and moved;
    CLU-01 re-review R2, R6, verification W1, X1): a cluster-id recorded for another -ClusterId, a -ClusterId recorded with another
    cluster-id, or no cluster-id at all is refused. A standalone node (no cluster) needs -Standalone and a new
    -ClusterId (or one recorded as that same node). The first successful run records the cluster-id.

.EXAMPLE
    pwsh ./scripts/Set-OvervisorOpsToken.ps1 -ClusterId acme-lab -PveHost root@10.20.0.21 -DockerHost admin@10.20.0.68 -DryRun
    pwsh ./scripts/Set-OvervisorOpsToken.ps1 -ClusterId acme-lab -PveHost root@10.20.0.21 -ConfigFile ./token-site.json
    pwsh ./scripts/Set-OvervisorOpsToken.ps1 -ClusterId edge -PveHost root@10.20.0.81 -Standalone -ConfigFile ./token-site.json -DryRun
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$NodeConfig,   # also the role OvervisorNode (Sys.Modify) on /nodes; a run without it takes that role away
    [switch]$SdnConfig,    # also the role OvervisorSdn (SDN.Allocate) on /sdn; a run without it takes that role away
    [switch]$Standalone,   # the host is a standalone node (no cluster-id); only for a new -ClusterId (re-review R6)
    [ValidatePattern('(?-i)^[a-z][a-z0-9-]{1,30}\z')]
    [string]$ClusterId,     # default: -DefaultCluster
    [string]$PveHost,       # user@a node of the cluster; default: -DefaultPveHost, for -DefaultCluster only
    # This site (docs/DEPLOY.md, "Token scripts"). Each can come from the settings file instead (-ConfigFile, or the
    # environment variable OVERVISOR_TOKEN_CONFIG): a JSON object with these names. The command line wins.
    [Alias('AppHost')]
    [string]$DockerHost,           # required: user@address of the host that runs overvisor (ssh, sudo -n)
    [ValidateSet('File', 'OnePassword')]
    [string]$SecretStore,          # File (default): only the file on that host; OnePassword: also a 1Password item
    [string]$Vault,                # required with -SecretStore OnePassword
    [string]$BaseDir,              # default /etc/overvisor
    [string]$AppDir,               # default /opt/overvisor (only named in advice)
    [string]$DefaultCluster,       # the cluster on the compose file's single-file mounts; default: none
    [string]$DefaultClusterUuid,   # its cluster-id
    [string]$DefaultPveHost,       # its -PveHost when none is given
    [string]$ConfigFile
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# The command line as given. Parameters are script-scope variables, and the settings further down use the same names;
# without this copy a run with -ClusterId lab2 was once run as the default cluster (found while fixing the CLU-01
# re-review; the H3 check then refused it, so nothing was ever changed on the wrong cluster).
$script:CommandLine = @{}
foreach ($k in $PSBoundParameters.Keys) { $script:CommandLine[$k] = $PSBoundParameters[$k] }

# ---- what we want (docs/PVE-PRIVILEGES.md) ----------------------------------------------------------------------------

$script:User = 'overvisor-ops@pve'
$script:TokenName = 'console'
$script:TokenId = 'overvisor-ops@pve!console'
$script:ClusterIdRe = '^[a-z][a-z0-9-]{1,30}\z'   # used with -cmatch (case-sensitive), like the API's fullmatch
$script:PveHostRe = '^[A-Za-z0-9_][A-Za-z0-9_.-]*@[A-Za-z0-9][A-Za-z0-9.:-]*\z'   # user@host; never an ssh option
$script:ReservedIds = @('cluster-id', 'token', 'ops-token')  # the default cluster's own file names in <BaseDir>/pve
$script:RecordRe = '^[A-Za-z0-9][A-Za-z0-9:._-]{0,79}\z'   # what may be recorded (and written unquoted by the remote sh)

# ---- this site's settings (GEN-01): nothing about one deployment is built in ------------------------------------------
# From the command line, else the settings file (-ConfigFile; a JSON object with the parameters' names), else these
# defaults. The default cluster is the one whose files are the compose file's single-file mounts
# (<BaseDir>/pve/token, pve-root-ca.pem, ops-token); leave it empty when every cluster has its own directory
# <BaseDir>/pve/<cid>/ (a new installation: docs/DEPLOY.md). -DefaultClusterUuid is that cluster's /cluster/status
# cluster-id, so it is known before its record exists (CLU-01 review H3).
$script:SiteDefaults = [ordered]@{
    DockerHost = ''; SecretStore = 'File'; Vault = ''; BaseDir = '/etc/overvisor'; AppDir = '/opt/overvisor'
    DefaultCluster = ''; DefaultClusterUuid = ''; DefaultPveHost = ''
}

# $Given: the parameters given on the command line. Returns every setting; refuses an unknown key in the file.
function Get-SiteSettings([System.Collections.IDictionary]$Given, [string]$ConfigFile) {
    $out = @{}
    foreach ($k in $script:SiteDefaults.Keys) { $out[$k] = $script:SiteDefaults[$k] }
    $file = $ConfigFile
    if (-not $file) { $file = [string]$env:OVERVISOR_TOKEN_CONFIG }
    if ($file) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "the settings file $file does not exist" }
        try { $doc = Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable } catch { throw "the settings file $file is not JSON" }
        if ($doc -isnot [System.Collections.IDictionary]) { throw "the settings file $file must hold a JSON object" }
        foreach ($k in $doc.Keys) {
            if ($k -cnotin @($script:SiteDefaults.Keys)) { throw "the settings file ${file}: unknown setting '$k' (known: $(@($script:SiteDefaults.Keys) -join ', '))" }
            if ($doc[$k] -isnot [string]) { throw "the settings file ${file}: '$k' must be a string" }
            $out[$k] = $doc[$k]
        }
    }
    foreach ($k in $script:SiteDefaults.Keys) { if ($Given.Contains($k)) { $out[$k] = [string]$Given[$k] } }
    $out
}

# Checks the settings and makes them this run's. Every refusal comes before the first call to a host.
function Set-Site([System.Collections.IDictionary]$Settings) {
    $s = @{}
    foreach ($k in $script:SiteDefaults.Keys) { $s[$k] = if ($Settings.Contains($k)) { [string]$Settings[$k] } else { $script:SiteDefaults[$k] } }
    foreach ($k in 'BaseDir', 'AppDir') {   # goes unquoted into remote commands
        if ($s[$k] -cnotmatch '^(/[A-Za-z0-9_][A-Za-z0-9._-]*)+\z') { throw "-$k '$($s[$k])' is not a plain absolute path" }
    }
    foreach ($k in 'DockerHost', 'DefaultPveHost') {
        if ($s[$k] -and $s[$k] -cnotmatch $script:PveHostRe -and -not ($k -ceq 'DockerHost' -and $s[$k] -ceq 'local')) { throw "-$k '$($s[$k])' is not user@host$(if ($k -ceq 'DockerHost') { ' or local' })" }
    }
    if ($s.SecretStore -cnotin @('File', 'OnePassword')) { throw "-SecretStore '$($s.SecretStore)' is not File or OnePassword" }
    if ($s.SecretStore -ceq 'OnePassword' -and -not $s.Vault) { throw '-SecretStore OnePassword needs -Vault (the vault that gets the item)' }
    if ($s.DefaultCluster) {
        if ($s.DefaultCluster -cnotmatch $script:ClusterIdRe) { throw "-DefaultCluster '$($s.DefaultCluster)' is not a slug ([a-z][a-z0-9-]{1,30})" }
        if ($s.DefaultCluster -cin $script:ReservedIds) { throw "-DefaultCluster '$($s.DefaultCluster)' is reserved" }
    } elseif ($s.DefaultClusterUuid -or $s.DefaultPveHost) { throw '-DefaultClusterUuid and -DefaultPveHost need -DefaultCluster' }
    if ($s.DefaultClusterUuid -and $s.DefaultClusterUuid -cnotmatch $script:RecordRe) { throw "-DefaultClusterUuid '$($s.DefaultClusterUuid)' is not a cluster-id" }
    $script:DockerHost = $s.DockerHost
    $script:SecretStore = $s.SecretStore
    $script:Vault = $s.Vault
    $script:BaseDir = $s.BaseDir
    $script:AppDir = $s.AppDir
    $script:DefaultCluster = $s.DefaultCluster
    $script:DefaultClusterUuid = $s.DefaultClusterUuid
    $script:DefaultPveHost = $s.DefaultPveHost
    $script:RecordRoot = "$($s.BaseDir)/pve/.records"
}

# The remote programs below are written with /etc/overvisor; this puts in this site's -BaseDir (a plain path).
function Use-BaseDir([string]$Command) { $Command.Replace('/etc/overvisor', $script:BaseDir) }

<#
    Where one cluster's ops token lives. The default cluster has the single-file mounts and the names from before
    CLU-01, so a re-run on it changes nothing; every other cluster gets its own directory and item.
#>
function Get-ClusterPaths([string]$ClusterId) {
    if ($ClusterId -cnotmatch $script:ClusterIdRe) { throw "-ClusterId '$ClusterId' is not a slug ([a-z][a-z0-9-]{1,30})" }
    if ($ClusterId -cin $script:ReservedIds) { throw "-ClusterId '$ClusterId' is reserved: it is the name of one of the default cluster's files in $($script:BaseDir)/pve" }
    if ($script:DefaultCluster -and $ClusterId -ceq $script:DefaultCluster) {
        return [pscustomobject]@{
            Dir = "$($script:BaseDir)/pve"; OwnDir = $false
            TokenFile = "$($script:BaseDir)/pve/ops-token"
            ItemTitle = 'overvisor-pve-ops-token'
            ContainerFile = '/run/secrets/pve_ops_token'
        }
    }
    [pscustomobject]@{
        Dir = "$($script:BaseDir)/pve/$ClusterId"; OwnDir = $true
        TokenFile = "$($script:BaseDir)/pve/$ClusterId/ops-token"
        ItemTitle = "overvisor-pve-ops-token-$ClusterId"
        ContainerFile = "/run/secrets/pve/$ClusterId/ops-token"
    }
}

# Defaults so the functions work when dot-sourced (the tests); Invoke-Main sets them per run.
Set-Site @{}
$script:ClusterId = 'example'
$script:Paths = Get-ClusterPaths 'example'
$script:ItemTitle = $script:Paths.ItemTitle
$script:TokenFile = $script:Paths.TokenFile

$script:Roles = [ordered]@{
    OvervisorOps      = @(
        'VM.Audit', 'VM.PowerMgmt', 'VM.Snapshot', 'VM.Snapshot.Rollback', 'VM.Backup', 'VM.Migrate', 'VM.Allocate',
        'VM.Clone', 'VM.Config.CPU', 'VM.Config.Memory', 'VM.Config.Disk', 'VM.Config.Network', 'VM.Config.CDROM',
        'VM.Config.HWType', 'VM.Config.Options', 'VM.Config.Cloudinit', 'VM.Console', 'Datastore.Audit',
        'Datastore.AllocateSpace', 'Datastore.AllocateTemplate', 'SDN.Use', 'Mapping.Use', 'Pool.Audit', 'Sys.Audit',
        'Sys.PowerMgmt', 'Sys.AccessNetwork')
    OvervisorCluster  = @('Sys.Audit', 'Sys.Console', 'Sys.Modify')
    OvervisorIsoAdmin = @('Datastore.Allocate')
}
# Only with -NodeConfig (NET-01 phase 2): Invoke-Main puts it into the roles above, or takes it out.
$script:NodeRole = 'OvervisorNode'
$script:NodeConfig = $false
# The same with -SdnConfig (SDN-01 phase 2).
$script:SdnRole = 'OvervisorSdn'
$script:SdnConfig = $false
# Never on this identity, whatever a role says.
$script:Forbidden = @('Permissions.Modify', 'User.Modify', 'Group.Allocate', 'Realm.Allocate', 'Realm.AllocateUser')

$script:StorageRe = '^[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]$'
$script:UsedContent = @('images', 'rootdir', 'iso', 'vztmpl', 'backup', 'import', 'snippets')
$script:IsoContent = @('iso', 'vztmpl')

# ---- helpers ----------------------------------------------------------------------------------------------------------

function Text($v) { if ($null -eq $v) { return '' } ([string](@($v) -join "`n")).Trim() }

<#
    Runs a native command. Output is returned, never printed. On a non-zero exit it throws with the command name and
    stderr only: stdout can hold a secret (pveum token add, op read), so it is never part of an error.
#>
function Invoke-Native {
    param(
        [Parameter(Mandatory)][string]$Exe,
        [Parameter(Mandatory)][string[]]$Arguments,
        [string]$InputText,
        [switch]$AllowFail,
        [string]$What = ''
    )
    $ErrorActionPreference = 'Continue'
    if ($PSBoundParameters.ContainsKey('InputText')) {
        $all = @($InputText | & $Exe @Arguments 2>&1)
    } else {
        $all = @(& $Exe @Arguments 2>&1)
    }
    $code = $LASTEXITCODE
    $out = Text ($all | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] })
    $err = Text ($all | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { $_.ToString() })
    if ($code -ne 0 -and -not $AllowFail) {
        $label = if ($What) { $What } else { $Exe }
        throw "$label failed (exit $code): $err"
    }
    [pscustomobject]@{ Out = $out; Err = $err; Exit = $code }
}

# Quote one word for the remote POSIX shell.
function Format-ShWord([string]$s) {
    if ($s -match '^[A-Za-z0-9_./:=,@%+-]+$') { return $s }
    "'" + $s.Replace("'", "'\''") + "'"
}

function Invoke-Pve {
    param([Parameter(Mandatory)][string[]]$Words, [switch]$AllowFail, [string]$InputText)
    $cmd = ($Words | ForEach-Object { Format-ShWord $_ }) -join ' '
    $a = @{ Exe = 'ssh'; Arguments = @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', $script:PveHost, $cmd); AllowFail = $AllowFail; What = "$($script:PveHost): $($Words[0..([Math]::Min(3, $Words.Count - 1))] -join ' ')" }
    if ($PSBoundParameters.ContainsKey('InputText')) { $a.InputText = $InputText }
    Invoke-Native @a
}

function Invoke-Docker {
    param([Parameter(Mandatory)][string]$Command, [string]$InputText, [switch]$AllowFail, [string]$What = 'docker host')
    $a = @{ Exe = 'ssh'; Arguments = @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', $script:DockerHost, $Command); AllowFail = $AllowFail; What = $What }
    if ($script:DockerHost -ceq 'local') { $a.Exe = 'sh'; $a.Arguments = @('-c', $Command) }   # this computer is the docker host
    if ($PSBoundParameters.ContainsKey('InputText')) { $a.InputText = $InputText }
    Invoke-Native @a
}

function Invoke-Op {
    param([Parameter(Mandatory)][string[]]$Arguments, [string]$InputText, [switch]$AllowFail, [string]$What = 'op')
    $a = @{ Exe = 'op'; Arguments = $Arguments; AllowFail = $AllowFail; What = $What }
    if ($PSBoundParameters.ContainsKey('InputText')) { $a.InputText = $InputText }
    Invoke-Native @a
}

function ConvertFrom-JsonText([string]$s, [string]$what) {
    if (-not $s) { return @() }
    try { return ,@($s | ConvertFrom-Json -Depth 20) } catch { throw "$what did not return JSON" }
}

function Get-Sha256Hex([string]$s) {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($s)
    ([System.Security.Cryptography.SHA256]::HashData($bytes) | ForEach-Object { $_.ToString('x2') }) -join ''
}

$script:Changes = [System.Collections.Generic.List[string]]::new()
# Do (or, with -DryRun, only announce) one change.
function Step([string]$Description, [scriptblock]$Action) {
    if ($script:DryRun) {
        Write-Host "  would: $Description" -ForegroundColor Yellow
        $script:Changes.Add("would: $Description")
        return
    }
    Write-Host "  doing: $Description" -ForegroundColor Cyan
    & $Action
    $script:Changes.Add($Description)
}

# A property that may be absent (StrictMode would throw on a missing one).
function Get-Prop($o, [string]$Name) {
    if ($null -eq $o) { return $null }
    if ($o -is [System.Collections.IDictionary]) { return $o[$Name] }
    $p = $o.PSObject.Properties[$Name]
    if ($p) { $p.Value } else { $null }
}

function Split-List($v) {
    if ($null -eq $v) { return @() }
    if ($v -is [array]) { return @($v | ForEach-Object { [string]$_ } | Where-Object { $_ }) }
    @(([string]$v) -split '[,;\s]+' | Where-Object { $_ })
}

# ---- recorded cluster-ids (CLU-01 re-review R2, R6; verification V2, V4, W1) ----------------------------------------
# Each cluster these scripts have set up has its Proxmox cluster-id recorded on the docker host in a directory only root can
# write (verification W1): /etc/overvisor/pve/.records/<cid>/cluster-id (the default cluster too), the directories root:root 0755,
# the records root 0444, never in a directory the API's uid (10098) can write. The default cluster's id can also be
# given (-DefaultClusterUuid), so it is known before its record exists. Not a secret. A standalone node (no cluster, no cluster-id) is recorded in two lines,
# standalone:<node name> and ca-sha256:<hex>, the SHA-256 of its /etc/pve/pve-root-ca.pem certificate (DER): unique per
# install, unlike its node name; standalone nodes are compared by it (verification V2). A record in the old one-line
# standalone:<node> form is refused with an explanation, never taken as a match. Written once, when a run first
# succeeds: mktemp in the record directory, chmod, mv -T, refusing a symlink or non-regular file at every step. Read,
# all of them, before any change (-DryRun too), each file opened once and checked through that open file (same inode
# as the path, regular, root, 0444, one link); the content of a record that fails a check is never printed.
# Records an earlier version wrote where 10098 can write (default cluster: /etc/overvisor/pve/cluster-id; the others:
# /etc/overvisor/pve/<cid>/cluster-id) are read the same way and moved into .records by the next passing run; one
# that is not a regular root-owned 0444 file refuses the run.
$script:CaRe = '^ca-sha256:[0-9a-f]{64}\z'
$script:Identity = $null
$script:IdentityCa = $null
$script:Records = $null

function Get-RecordDir([string]$ClusterId) { "$($script:RecordRoot)/$ClusterId" }
function Get-RecordPath([string]$ClusterId) { "$(Get-RecordDir $ClusterId)/cluster-id" }

# The read of every record (CLU-01 X1): one python3 run as root (the docker host has python3: DEPLOY-01's deploy-lib.sh uses
# it). Each record is opened with O_NOFOLLOW|O_NONBLOCK|O_NOCTTY and checked through that open file (fstat: the same
# inode as the path's lstat, regular, owned by the reading uid (root, under sudo), one link, 0444, at most 200 bytes)
# before a byte is read. A name swapped for a symlink between the lstat and the open fails the open (ELOOP), a FIFO
# opens without blocking and is refused as not regular, and uid 10098 cannot create a device node; so root never opens
# anything but the record. The old places (/etc/overvisor/pve/<cid>/, writable by 10098) are why: a shell
# `exec 3<"$f"` followed a symlink planted after the -L test and opened its target. A record whose directory is a
# symlink is refused too; that /etc/overvisor and /etc/overvisor/pve cannot be swapped is Assert-RecordDirsTrusted
# (X2). Prints "<path> ok <content, newlines as spaces>" or "<path> !<kind>", never the content of a refused record.
# No single quote in it: it is sent inside '...'.
$script:RecordReadPy = @'
import errno, glob, os, stat, sys
base = "/etc/overvisor/pve"
me = os.geteuid()
def check(f):
    if os.path.islink(os.path.dirname(f)) or os.path.islink(f):
        return b"!symlink"
    try:
        before = os.lstat(f)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(before.st_mode):
        return b"!not-regular"
    try:
        fd = os.open(f, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOENT, errno.ENXIO, errno.ENOTDIR):
            return b"!changed-while-read"
        raise
    try:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != (before.st_dev, before.st_ino) or not stat.S_ISREG(st.st_mode):
            return b"!changed-while-read"
        if st.st_uid != me or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o444:
            return b"!not-root-0444"
        if st.st_size > 200:
            return b"!too-large"
        data = os.read(fd, 201)
        if len(data) > 200:
            return b"!too-large"
        return b"ok " + data.replace(b"\n", b" ")
    finally:
        os.close(fd)
for f in [base + "/cluster-id"] + sorted(glob.glob(base + "/*/cluster-id")) + sorted(glob.glob(base + "/.records/*/cluster-id")):
    try:
        r = check(f)
    except OSError:
        r = b"!unreadable"
    if r is not None:
        sys.stdout.buffer.write(os.fsencode(f) + b" " + r + b"\n")
'@
$script:RecordReadPy = $script:RecordReadPy.Replace("`r`n", "`n")   # a Windows checkout may have CRLF
$script:RecordReadCommand = "sudo -n timeout 30 python3 -I -c '$($script:RecordReadPy)'"

# CLU-01 X2: the records are safe in .records only while nobody but root can rename or replace /etc/overvisor,
# /etc/overvisor/pve or .records itself (a 10098-writable /etc/overvisor/pve would let the API's uid rename .records
# away and plant its own, deleting the records and with them the R2/V2 protection). Checked before anything else on
# docker host, -DryRun too: each is a directory (not a symlink) owned by uid 0 and not group- or other-writable. .records
# may be missing (the first record creates it root:root 0755).
$script:TrustCommand = 'sudo -n timeout 30 sh -c ''for d in /etc/overvisor /etc/overvisor/pve /etc/overvisor/pve/.records; do if [ -L "$d" ]; then echo "$d symlink"; elif [ -d "$d" ]; then echo "$d $(stat -c %u:%a "$d")"; elif [ -e "$d" ]; then echo "$d not-a-directory"; else echo "$d missing"; fi; done'''
function Assert-RecordDirsTrusted {
    $r = Invoke-Docker -Command (Use-BaseDir $script:TrustCommand) -What "docker host: check $($script:BaseDir)/pve"
    $base = $script:BaseDir
    $seen = @{}
    foreach ($line in @($r.Out -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        $d, $state = $line -split ' ', 2
        if ($d -cnotin @($base, "$base/pve", "$base/pve/.records")) { continue }
        $seen[$d] = $true
        $ok = $false
        if ($state -cmatch '^(\d+):([0-7]{3,4})\z') { $ok = ([int]$Matches[1] -eq 0) -and (([Convert]::ToInt32($Matches[2], 8) -band 0x12) -eq 0) }
        elseif ($d -ceq "$base/pve/.records" -and $state -ceq 'missing') { $ok = $true }
        if (-not $ok) {
            # F2 (PESTER-01 review): the fix makes it exactly root:root 0755 (go-w alone would leave a 10098:10098 0750
            # directory root:root 0750, which locks the API out of the per-cluster files it reads through that mount).
            # Two commands, not one `&&` chain: each is shown as it is run, and if the chown fails the chmod is still harmless
            # (the next run refuses again). A symlink, a file or a missing directory gets other advice (never chown/chmod).
            $shown = if ($state -cmatch '^(\d+):([0-7]{3,4})\z') { "owned by uid $($Matches[1]), mode $($Matches[2])" } else { $state }
            $fix = switch -regex ($state) {
                '^\d+:[0-7]+\z' { "sudo chown root:root $d; sudo chmod 0755 $d"; break }
                '^missing\z' { "sudo install -d -o root -g root -m 0755 $d"; break }
                default { "make $d a real directory, root:root 0755, by hand; look first: sudo ls -la $($d -replace '/[^/]+$', '')" }
            }
            throw "docker host: $d is $shown, but it must be a directory owned by root that only root can write (root:root 0755): the cluster-id records in $base/pve/.records are only safe then (CLU-01 X2). Nothing was changed. Fix it on the docker host ($fix) and run again."
        }
    }
    foreach ($d in @($base, "$base/pve")) {
        if (-not $seen.Contains($d)) { throw "docker host: could not check $d. Nothing was changed." }
    }
}

# Every recorded cluster-id on the docker host: Ids (cid -> identity; -DefaultClusterUuid too), Ca (cid -> ca-sha256:<hex> of a
# standalone node), OnDisk (cids with a record in .records), Legacy (cid -> path of a record in the old place, to be
# moved) and Paths (cid -> where its record is). Refuses the run, without printing any record content, for a record
# that is not a regular root-owned 0444 file with one link, cannot be parsed, or disagrees with another for the same id.
function Get-RecordedClusterIds {
    $r = Invoke-Docker -Command (Use-BaseDir $script:RecordReadCommand) -What 'docker host: read the recorded cluster-ids'
    $pve = [regex]::Escape("$($script:BaseDir)/pve")
    $ids = [ordered]@{}
    if ($script:DefaultCluster -and $script:DefaultClusterUuid) { $ids[$script:DefaultCluster] = $script:DefaultClusterUuid }
    $ca = @{}
    $paths = @{}
    $legacy = @{}
    $seen = @{}
    $onDisk = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($line in @($r.Out -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        $path = ($line -split ' ', 2)[0]
        if ($line -cmatch "^($pve/\S*cluster-id) !([a-z0-9-]+)\z") {
            throw "docker host: $($Matches[1]) is not a regular root-owned 0444 cluster-id record ($($Matches[2])). Nothing was changed. Look at it on the docker host (sudo ls -l), remove it by hand if it is not a record this script wrote, and run again."
        }
        $m = [regex]::Match($line, "^$pve/(?:\.records/([a-z][a-z0-9-]{1,30})/|([a-z][a-z0-9-]{1,30})/)?cluster-id ok (\S+)(?: (\S+))?\z")
        if (-not $m.Success -or $m.Groups[3].Value -cnotmatch $script:RecordRe -or
            ($m.Groups[4].Success -and ($m.Groups[4].Value -cnotmatch $script:CaRe -or -not $m.Groups[3].Value.StartsWith('standalone:')))) {
            $shown = if ($path -cmatch "^$pve/[A-Za-z0-9._/-]*\z") { $path } else { "a file under $($script:BaseDir)/pve" }
            throw "docker host: the cluster-id record $shown cannot be read (its content is not shown). Nothing was changed. Fix the cluster-id records under $($script:BaseDir)/pve by hand."
        }
        $isNew = $m.Groups[1].Success
        $id = if ($isNew) { $m.Groups[1].Value } elseif ($m.Groups[2].Success) { $m.Groups[2].Value } else { $script:DefaultCluster }
        if (-not $id) { throw "docker host: $path is the record of a cluster on the single-file mounts, but no -DefaultCluster is set. Nothing was changed. Run again with -DefaultCluster <its id>." }
        $val = $m.Groups[3].Value
        $key = "$val $(if ($m.Groups[4].Success) { $m.Groups[4].Value })"
        if ($seen.Contains($id) -and $seen[$id] -cne $key) {
            throw "the docker host holds two different cluster-id records for '$id' ($($paths[$id]) and $path). Nothing was changed. Keep the right one as $(Get-RecordPath $id), remove the other by hand, and run again."
        }
        if ($script:DefaultClusterUuid -and $id -ceq $script:DefaultCluster -and $val -cne $script:DefaultClusterUuid) {
            throw "docker host: $path records a cluster-id for $id that is not -DefaultClusterUuid ($($script:DefaultClusterUuid)). Nothing was changed. Fix it by hand."
        }
        $seen[$id] = $key
        $ids[$id] = $val
        if ($m.Groups[4].Success) { $ca[$id] = $m.Groups[4].Value }
        if ($isNew) { $null = $onDisk.Add($id); $paths[$id] = $path }
        else { $legacy[$id] = $path; if (-not $paths.Contains($id)) { $paths[$id] = $path } }
    }
    [pscustomobject]@{ Ids = $ids; Ca = $ca; OnDisk = $onDisk; Legacy = $legacy; Paths = $paths }
}

# ca-sha256:<hex>: the SHA-256 of -PveHost's cluster CA certificate (DER), what tells one standalone install from another
# (verification V2). Read-only: cat over the same ssh.
function Get-HostCaSha256 {
    $raw = (Invoke-Pve -Words @('cat', '/etc/pve/pve-root-ca.pem')).Out
    $m = [regex]::Match([string]$raw, '-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----')
    if (-not $m.Success) { throw "$($script:PveHost): /etc/pve/pve-root-ca.pem holds no PEM certificate, so this standalone node cannot be identified. Nothing was changed." }
    try { $der = [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', '')) }
    catch { throw "$($script:PveHost): /etc/pve/pve-root-ca.pem cannot be decoded, so this standalone node cannot be identified. Nothing was changed." }
    'ca-sha256:' + (([System.Security.Cryptography.SHA256]::HashData($der) | ForEach-Object { $_.ToString('x2') }) -join '')
}

# The refusal for a standalone record in the one-line form written before verification V2 (node name only).
function Get-OldStandaloneRecordText([string]$Who, [string]$Rec, [string]$NodeName) {
    "the docker host records '$Who' in the old form '$Rec' (node name only), which cannot tell two standalone hosts called " +
    "'$NodeName' apart. Nothing was changed. If $($script:PveHost) is $Who's host, remove $(if ($script:Records -and $script:Records.Paths.Contains($Who)) { $script:Records.Paths[$Who] } else { Get-RecordPath $Who }) on the docker host by " +
    "hand and run again with -ClusterId $Who -Standalone: the record is written again with the host's CA fingerprint. " +
    "If it is not, check -PveHost."
}

<#
    Whether -PveHost may be set up as -ClusterId (CLU-01 review H3, re-review R2 and R6), decided before any change from
    the host's /cluster/status and every cluster-id recorded on the docker host. Refused:
      - a host whose cluster-id is recorded for another -ClusterId (a copied command line with the old -PveHost would
        REMINT that cluster's token and store its new secret under this id);
      - a -ClusterId whose recorded cluster-id differs from the host's;
      - a host that reports no cluster-id, unless -Standalone is given and the host is a standalone node (no cluster
        row) for a -ClusterId that is new or recorded as that same standalone node (a re-run);
      - a standalone node is the same one only by its CA fingerprint (verification V2): another host with the same
        node name is a different node; a record in the old standalone:<node> form is refused with an explanation.
    A Proxmox name that differs from -ClusterId is only a warning. Returns the identity to record and sets
    $script:IdentityCa (the CA fingerprint of a standalone node, else $null).
#>
function Resolve-ClusterIdentity([string]$Name, [string]$Cid, [bool]$HasClusterRow, [string]$NodeName, $Records) {
    $me = $script:ClusterId
    $h = $script:PveHost
    $mine = if ($Records.Ids.Contains($me)) { [string]$Records.Ids[$me] } else { $null }
    $ca = $null
    $script:IdentityCa = $null
    if (-not $Cid) {
        if ($HasClusterRow) { throw "$h reports a cluster$(if ($Name) { " ('$Name')" }) without a cluster-id. Nothing was changed. Check -PveHost." }
        if (-not $script:Standalone) {
            if ($mine) { throw "$h reports no cluster-id, but '$me' is recorded as $mine. Nothing was changed. Check -PveHost." }
            throw "$h reports no cluster-id (a standalone node?). Nothing was changed. For a standalone node and a new -ClusterId, run again with -Standalone."
        }
        if (-not $NodeName) { throw "$h reports neither a cluster-id nor its own node name. Nothing was changed." }
        $id = "standalone:$NodeName"
        $ca = Get-HostCaSha256
    } else {
        $id = $Cid
        if ($script:Standalone) { Write-Warning "-Standalone is ignored: $h reports cluster-id $Cid." }
    }
    if ($id -cnotmatch $script:RecordRe) { throw "$h reports an unexpected cluster-id ('$id'). Nothing was changed." }
    foreach ($other in @($Records.Ids.Keys)) {
        if ($other -ceq $me) { continue }
        $rec = [string]$Records.Ids[$other]
        $rca = $Records.Ca[$other]
        if ($ca) {
            if ($rca -and $rca -ceq $ca) {
                throw "$h is a node of $other (the standalone node recorded with $ca on the docker host), not of '$me'. Nothing was changed. Check -PveHost and -ClusterId."
            }
            if (-not $rca -and $rec -ceq $id) { throw (Get-OldStandaloneRecordText $other $rec $NodeName) }
        } elseif ($rec -ceq $id) {
            throw "$h is a node of $other (cluster-id $id, recorded on the docker host), not of '$me'. Nothing was changed. Check -PveHost and -ClusterId."
        }
    }
    if ($mine) {
        $mineCa = $Records.Ca[$me]
        if ($ca -and $mine -ceq $id -and -not $mineCa) { throw (Get-OldStandaloneRecordText $me $mine $NodeName) }
        if ($mine -cne $id -or $mineCa -cne $ca) {
            $shown = if ($ca) { "standalone node with $ca" } else { "cluster-id '$id'" }
            $rec = if ($mineCa) { "$mine with $mineCa" } else { $mine }
            throw "$h is not a node of $me ($shown; $me is recorded as $rec). Nothing was changed. Check -PveHost."
        }
    }
    $script:IdentityCa = $ca
    if ($Name -and $Name -cne $me) { Write-Warning "The Proxmox cluster is named '$Name' but -ClusterId is '$me'. Check that this is the cluster you mean." }
    $id
}

# Writes one record into .records/<cid> (verification W1): the directory is made root:root 0755 (install -d) and checked
# from inside (its real path, owned by root, writable by nobody else but root's group, holding nothing but cluster-id and this
# script's own mktemp files); a cluster-id that is a symlink or not a regular root-owned file is refused; the content
# goes to a mktemp file there, chmod 0444, then mv -T. Read back with owner, mode and link count.
function Write-ClusterRecordFile([string]$ClusterId, [string]$vals) {
    $dir = Get-RecordDir $ClusterId
    if ($vals -cnotmatch '^[A-Za-z0-9][A-Za-z0-9:._-]{0,79}( ca-sha256:[0-9a-f]{64})?\z') { throw "refusing to record '$vals'" }
    $null = Invoke-Docker -Command "sudo -n install -d -o 0 -g 0 -m 0755 $($script:RecordRoot) $dir" -What 'docker host: create the record directory (root 0755)'
    $null = Invoke-Docker -Command "sudo -n sh -c 'cd $dir && if [ -L cluster-id ]; then echo ""cluster-id is a symlink"" >&2; exit 3; fi && if [ ""`$(pwd -P)"" != ""$dir"" ] || [ ""`$(stat -c %u .)"" != ""`$(id -u)"" ] || [ -n ""`$(find . -maxdepth 0 \( -perm /002 -o \( -perm /020 ! -gid `$(id -g) \) \))"" ]; then echo ""$dir is not a directory only root can write"" >&2; exit 4; fi && if [ -e cluster-id ] && { [ ! -f cluster-id ] || [ ""`$(stat -c %u:%h cluster-id)"" != ""`$(id -u):1"" ]; }; then echo ""cluster-id is not a regular root-owned file"" >&2; exit 5; fi && if [ -n ""`$(find . -mindepth 1 ! -name cluster-id ! \( -name .cluster-id.\?\?\?\?\?\? -type f -uid `$(id -u) \) -print)"" ]; then echo ""unexpected entries in $dir"" >&2; exit 6; fi && t=`$(mktemp .cluster-id.XXXXXX) && printf ""%s\n"" $vals > ""`$t"" && chmod 0444 ""`$t"" && mv -T ""`$t"" cluster-id'" -What 'docker host: record the cluster-id'
    $r = Invoke-Docker -Command "sudo -n sh -c 'cd $dir && if [ -L cluster-id ] || [ ! -f cluster-id ]; then echo not-regular; else stat -c %u:%g:%a:%h cluster-id; cat cluster-id; fi'" -What 'docker host: read back the cluster-id'
    $got = @($r.Out -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ }) -join ' '
    if ($got -cne "0:0:444:1 $vals") { throw "docker host $dir/cluster-id does not hold the record (0:0 0444, one link) after writing it. The token is in place; run the script again." }
}

# The first time a run passes: moves records from the old places into .records (W1), then records this cluster's
# identity if it has no record yet. Never in a dry run (Step).
function Set-ClusterRecord {
    foreach ($cid in @($script:Records.Legacy.Keys | Sort-Object)) {
        $old = $script:Records.Legacy[$cid]
        $vals = if ($script:Records.Ca[$cid]) { "$($script:Records.Ids[$cid]) $($script:Records.Ca[$cid])" } else { [string]$script:Records.Ids[$cid] }
        $inNew = $script:Records.OnDisk.Contains($cid)
        Step "move the cluster-id record of $cid from $old to $(Get-RecordPath $cid) (a directory only root can write)" {
            if (-not $inNew) { Write-ClusterRecordFile $cid $vals }
            $null = Invoke-Docker -Command "sudo -n rm -f $old" -What 'docker host: remove the old cluster-id record'
        }
    }
    $path = Get-RecordPath $script:ClusterId
    $id = $script:Identity
    $ca = $script:IdentityCa
    $desc = if ($ca) { "$id ($ca)" } else { $id }
    if ($script:Records.OnDisk.Contains($script:ClusterId) -or $script:Records.Legacy.Contains($script:ClusterId)) { Write-Host "  ok: $path records $desc"; return }
    if ($id -cnotmatch $script:RecordRe) { throw "refusing to record '$id'" }
    if ($ca -and $ca -cnotmatch $script:CaRe) { throw "refusing to record '$ca'" }
    $vals = if ($ca) { "$id $ca" } else { $id }
    Step "record cluster-id $desc for $($script:ClusterId) on the docker host ($path, 0:0 0444, in a directory only root can write)" {
        Write-ClusterRecordFile $script:ClusterId $vals
    }
}

# ---- steps ------------------------------------------------------------------------------------------------------------

function Test-Preflight {
    Write-Host '0. Checking access'
    $v = Invoke-Pve -Words @('pveversion')
    if ($v.Out -notmatch 'pve-manager/9\.') { Write-Warning "$($script:PveHost) reports '$($v.Out)'; this script was written against Proxmox VE 9.3.1" }
    Write-Host "  cluster $($script:ClusterId), $($script:PveHost): $($v.Out)"
    Assert-RecordDirsTrusted
    Write-Host "  docker host: sudo works; $($script:BaseDir) and $($script:BaseDir)/pve are directories only root can write"
    Assert-ClusterIdentity
    if ($script:SecretStore -ceq 'OnePassword') {
        $null = Invoke-Op -Arguments @('vault', 'get', $script:Vault, '--format', 'json') -What "op vault get $($script:Vault)"
        Write-Host "  1Password: vault $($script:Vault) reachable"
    }
}

<#
    -PveHost must be a node of the cluster named by -ClusterId (CLU-01 review H3, re-review R2/R6), checked from
    /cluster/status and the cluster-ids recorded on the docker host before any change (Resolve-ClusterIdentity). Without it,
    "-ClusterId lab3" with a node of lab2 would REMINT lab2's ops token (lab2's API loses its writes) and store lab2's
    new secret as lab3's, which the API would then send to lab3's endpoints. Prints only names and cluster-ids.
#>
function Assert-ClusterIdentity {
    $st = ConvertFrom-JsonText (Invoke-Pve -Words @('pvesh', 'get', '/cluster/status', '--output-format', 'json')).Out 'pvesh get /cluster/status'
    $cl = @($st | Where-Object { (Get-Prop $_ 'type') -eq 'cluster' })
    $nodes = @($st | Where-Object { (Get-Prop $_ 'type') -eq 'node' })
    $local = @($nodes | Where-Object { [int](Get-Prop $_ 'local') -eq 1 })
    $nodeName = if ($local.Count) { [string](Get-Prop $local[0] 'name') } elseif ($nodes.Count -eq 1) { [string](Get-Prop $nodes[0] 'name') } else { '' }
    $name = if ($cl.Count) { [string](Get-Prop $cl[0] 'name') } else { '' }
    $cid = if ($cl.Count) { [string](Get-Prop $cl[0] 'cluster-id') } else { '' }
    $script:Records = Get-RecordedClusterIds
    $script:Identity = Resolve-ClusterIdentity $name $cid ($cl.Count -gt 0) $nodeName $script:Records
    Write-Host "  Proxmox cluster $(if ($name) { $name } else { '(standalone)' }), cluster-id $(if ($cid) { $cid } else { "(none reported; $($script:Identity))" })"
}

function Get-StoragePlan {
    $cfg = ConvertFrom-JsonText (Invoke-Pve -Words @('pvesh', 'get', '/storage', '--output-format', 'json')).Out 'pvesh get /storage'
    $used = @(); $iso = @()
    foreach ($s in $cfg) {
        $name = [string](Get-Prop $s 'storage')
        if ($name -notmatch $script:StorageRe) { throw "unexpected storage name '$name'" }
        $content = Split-List (Get-Prop $s 'content')
        if (@($content | Where-Object { $_ -in $script:UsedContent }).Count -gt 0) { $used += $name }
        if (@($content | Where-Object { $_ -in $script:IsoContent }).Count -gt 0) { $iso += $name }
    }
    [pscustomobject]@{ Used = @($used | Sort-Object); Iso = @($iso | Sort-Object) }
}

# The ACL lines for one subject (the user or the token): path, role, propagate.
function Get-AclPlan($storage) {
    $lines = [System.Collections.Generic.List[object]]::new()
    $add = { param($p, $r, $prop) $lines.Add([pscustomobject]@{ Path = $p; Role = $r; Propagate = [int]$prop }) }
    & $add '/vms' 'OvervisorOps' 1
    foreach ($s in $storage.Used) { & $add "/storage/$s" 'OvervisorOps' 1 }
    foreach ($s in $storage.Iso) { & $add "/storage/$s" 'OvervisorIsoAdmin' 1 }
    & $add '/sdn/zones/localnetwork' 'OvervisorOps' 1
    & $add '/mapping' 'OvervisorOps' 1
    & $add '/nodes' 'OvervisorOps' 1
    & $add '/' 'OvervisorCluster' 0
    if ($script:NodeConfig) { & $add '/nodes' $script:NodeRole 1 }
    if ($script:SdnConfig) { & $add '/sdn' $script:SdnRole 1 }
    , $lines.ToArray()
}

function Set-Roles {
    Write-Host '1. Roles'
    $have = ConvertFrom-JsonText (Invoke-Pve -Words @('pveum', 'role', 'list', '--output-format', 'json')).Out 'pveum role list'
    foreach ($name in $script:Roles.Keys) {
        $want = @($script:Roles[$name] | Sort-Object)
        $privs = $want -join ','
        $role = @($have | Where-Object { (Get-Prop $_ 'roleid') -eq $name })
        if ($role.Count -eq 0) {
            Step "create role $name ($($want.Count) privileges)" { $null = Invoke-Pve -Words @('pveum', 'role', 'add', $name, '--privs', $privs) }
        } else {
            $cur = @(Split-List (Get-Prop $role[0] 'privs') | Sort-Object)
            if (($want -join ',') -ne ($cur -join ',')) {
                $extra = @($cur | Where-Object { $_ -notin $want }); $missing = @($want | Where-Object { $_ -notin $cur })
                $adds = if ($missing.Count) { $missing -join ', ' } else { 'none' }
                $removes = if ($extra.Count) { $extra -join ', ' } else { 'none' }
                Step "set role $name exactly (adds: $adds; removes: $removes)" {
                    $null = Invoke-Pve -Words @('pveum', 'role', 'modify', $name, '--privs', $privs)
                }
            } else {
                Write-Host "  ok: role $name"
            }
        }
    }
}

function Set-User {
    Write-Host '2. User'
    $users = ConvertFrom-JsonText (Invoke-Pve -Words @('pveum', 'user', 'list', '--output-format', 'json')).Out 'pveum user list'
    if (@($users | Where-Object { (Get-Prop $_ 'userid') -eq $script:User }).Count -gt 0) {
        Write-Host "  ok: user $($script:User)"
        return $true
    }
    $comment = "overvisor write identity (ACT-01), created $(Get-Date -Format 'yyyy-MM-dd')"
    Step "create user $($script:User) (no password)" { $null = Invoke-Pve -Words @('pveum', 'user', 'add', $script:User, '--comment', $comment) }
    return (-not $script:DryRun)
}

# Make the ACL lines of one subject exactly the plan. $Kind is 'user' or 'token'.
function Set-Acls([string]$Kind, [string]$Subject, $Plan) {
    $flag = if ($Kind -eq 'user') { '--users' } else { '--tokens' }
    $all = ConvertFrom-JsonText (Invoke-Pve -Words @('pveum', 'acl', 'list', '--output-format', 'json')).Out 'pveum acl list'
    $mine = @($all | Where-Object { (Get-Prop $_ 'type') -eq $Kind -and (Get-Prop $_ 'ugid') -eq $Subject })
    foreach ($p in $Plan) {
        $cur = @($mine | Where-Object { (Get-Prop $_ 'path') -eq $p.Path -and (Get-Prop $_ 'roleid') -eq $p.Role })
        if ($cur.Count -gt 0 -and [int](Get-Prop $cur[0] 'propagate') -eq $p.Propagate) { Write-Host "  ok: $($p.Path) $($p.Role) ($Kind)"; continue }
        Step "ACL $($p.Path) $($p.Role) propagate=$($p.Propagate) for $Kind $Subject" {
            $null = Invoke-Pve -Words @('pveum', 'acl', 'modify', $p.Path, '--roles', $p.Role, $flag, $Subject, '--propagate', [string]$p.Propagate)
        }
    }
    foreach ($m in $mine) {
        $mp = [string](Get-Prop $m 'path'); $mr = [string](Get-Prop $m 'roleid')
        if (@($Plan | Where-Object { $_.Path -eq $mp -and $_.Role -eq $mr }).Count -eq 0) {
            if ($mr -ceq $script:NodeRole) { Write-Host "  without -NodeConfig this run takes the role $mr away from $Kind $Subject$(if ($script:DryRun) { ' (dry run: it would)' }): Overvisor cannot change the network of the nodes then" -ForegroundColor Yellow }
            if ($mr -ceq $script:SdnRole) { Write-Host "  without -SdnConfig this run takes the role $mr away from $Kind $Subject$(if ($script:DryRun) { ' (dry run: it would)' }): Overvisor cannot change SDN then" -ForegroundColor Yellow }
            Step "remove ACL $mp $mr for $Kind $Subject (not in the plan)" {
                $null = Invoke-Pve -Words @('pveum', 'acl', 'delete', $mp, '--roles', $mr, $flag, $Subject)
            }
        }
    }
}

# Another cluster's own directory on the docker host: created if missing, owner and mode set back if they drifted.
# The default cluster's directory /etc/overvisor/pve is left alone (the preflight checks that it exists).
function Set-TokenDir {
    if (-not $script:Paths.OwnDir) { return }
    $d = $script:Paths.Dir
    Write-Host "2b. docker host directory $d"
    $r = Invoke-Docker -Command "sudo -n sh -c 'if [ -d $d ]; then stat -c %u:%g:%a $d; else echo missing; fi'" -What 'docker host: inspect directory'
    if ($r.Out -eq 'missing') {
        if ($script:Records.OnDisk.Contains($script:ClusterId) -and $script:ClusterId -cne $script:DefaultCluster) {
            throw "docker host: $($script:ClusterId) has a cluster-id record but no directory $d. Is it the cluster on the single-file mounts ($($script:BaseDir)/pve/token)? Then run again with -DefaultCluster $($script:ClusterId): without it the running API would lose its token. Nothing was changed. If its directory was removed on purpose, remove $(Get-RecordDir $script:ClusterId) too."
        }
        Step "create directory $d on the docker host (10098:10098 0750)" {
            $null = Invoke-Docker -Command "sudo -n install -d -o 10098 -g 10098 -m 0750 $d" -What 'docker host: install -d'
        }
    } elseif ($r.Out -ne '10098:10098:750') {
        Step "fix owner/mode of directory $d (is $($r.Out))" {
            $null = Invoke-Docker -Command "sudo -n chown 10098:10098 $d && sudo -n chmod 0750 $d" -What 'docker host: chown/chmod directory'
        }
    } else {
        Write-Host "  ok: $d (10098:10098 0750)"
    }
}

# ---- token, ops-token and CA files on the docker host (PESTER-01 review F1) ---------------------------------------------------
# For every cluster but the default one these files live in /etc/overvisor/pve/<cid>/, which is 10098:10098 0750: the API's
# uid can replace any of them with a symlink, a FIFO or a hard link. So root never opens, writes, chowns or chmods them
# by name with a tool that follows a symlink (tee, sha256sum, chown, chmod, [ -f ]): python3 opens each once with
# O_NOFOLLOW|O_NONBLOCK, checks the open file (regular, one link, the inode it lstat-ed) and does everything through that
# fd. An existing file is rewritten in place, so it keeps its inode (a single-file bind mount keeps pointing at the old
# inode, ACT-01 review M2); a new one is created with O_CREAT|O_EXCL, which never follows a symlink either. The owner
# and mode are set through the fd before the content is written. Both programs are read-only up to their checks and
# print no file content (a sha256 only). This block is byte-identical in the three token scripts (asserted by their tests).
$script:FileInspectPy = @'
import errno, hashlib, os, stat, sys
path = sys.argv[1]
def state():
    if os.path.islink(os.path.dirname(path)):
        return "!symlink"
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        return "missing"
    if stat.S_ISLNK(before.st_mode):
        return "!symlink"
    if not stat.S_ISREG(before.st_mode):
        return "!not-regular"
    if before.st_nlink != 1:
        return "!links"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOENT, errno.ENXIO, errno.ENOTDIR):
            return "!changed-while-read"
        raise
    try:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != (before.st_dev, before.st_ino) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            return "!changed-while-read"
        h = hashlib.sha256()
        n = 0
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            n += len(b)
            if n > 1048576:
                return "!too-large"
            h.update(b)
        return "%d:%d:%o %s" % (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode), h.hexdigest())
    finally:
        os.close(fd)
sys.stdout.write(state() + "\n")
'@
$script:FileWritePy = @'
import base64, errno, hashlib, os, stat, sys
act, path = sys.argv[1], sys.argv[2]
uid, gid, mode = int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5], 8)
def refuse(why):
    sys.stderr.write(path + " " + why + "; root does not write, chown or chmod through it. Nothing was written to it.\n")
    sys.exit(3)
if act not in ("install", "install-new", "chown"):
    refuse("was not touched: unknown action " + act)
if os.path.islink(os.path.dirname(path)):
    refuse("is in a directory that is a symlink")
data = None
if act != "chown":
    data = base64.b64decode(sys.stdin.buffer.read())
flags = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC
try:
    before = os.lstat(path)
except FileNotFoundError:
    before = None
if act == "install-new":
    if before is not None:
        refuse("exists, but it did not when it was inspected")
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | flags, 0o600)
    except FileExistsError:
        refuse("appeared while it was created")
else:
    if before is None:
        refuse("does not exist (it did when it was inspected)")
    if stat.S_ISLNK(before.st_mode):
        refuse("is a symlink")
    if not stat.S_ISREG(before.st_mode):
        refuse("is not a regular file")
    if before.st_nlink != 1:
        refuse("has %d links" % before.st_nlink)
    try:
        fd = os.open(path, (os.O_RDONLY if data is None else os.O_RDWR) | flags)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOENT, errno.ENXIO, errno.ENOTDIR):
            refuse("changed while it was opened")
        raise
    st = os.fstat(fd)
    if (st.st_dev, st.st_ino) != (before.st_dev, before.st_ino) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        refuse("changed while it was opened")
os.fchown(fd, uid, gid)
os.fchmod(fd, mode)
if data is not None:
    os.ftruncate(fd, 0)
    n = 0
    while n < len(data):
        n += os.pwrite(fd, data[n:], n)
    os.fsync(fd)
h = hashlib.sha256()
off = 0
while True:
    b = os.pread(fd, 65536, off)
    if not b:
        break
    h.update(b)
    off += len(b)
st = os.fstat(fd)
os.close(fd)
sys.stdout.write("%d:%d:%o:%d %s\n" % (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode), st.st_nlink, h.hexdigest()))
'@
$script:FileInspectPy = $script:FileInspectPy.Replace("`r`n", "`n")   # a Windows checkout may have CRLF
$script:FileWritePy = $script:FileWritePy.Replace("`r`n", "`n")

# $null when $Path is missing; otherwise Mode (uid:gid:mode, e.g. 10098:10098:400) and Hash (sha256). Refuses a
# symlink, a non-regular file, a file with other links or one that changes while it is read; never shows its content.
function Get-ProtectedFile([string]$Path) {
    $r = Invoke-Docker -Command "sudo -n timeout 30 python3 -I -c '$($script:FileInspectPy)' $Path" -What "docker host: inspect $Path"
    $line = $r.Out.Trim()
    if ($line -ceq 'missing') { return $null }
    if ($line -cmatch '^(\d+:\d+:[0-7]{1,4}) ([0-9a-f]{64})\z') { return [pscustomobject]@{ Mode = $Matches[1]; Hash = $Matches[2] } }
    $kind = if ($line -cmatch '^!([a-z-]+)\z') { $Matches[1] } else { 'unexpected answer' }
    $dir = $Path -replace '/[^/]+$', ''
    $head = "docker host: $Path is not a regular file with one link ($kind). Root does not read, write, chown or chmod it through a link (PESTER-01 F1); nothing was written to it."
    if ($dir -cne "$($script:BaseDir)/pve") {
        # another cluster's directory, 10098:10098 0750, mounted whole: a restart sees the new file (the API reads the
        # token and CA files at start; only an ops-token is read again before each write)
        throw "$head $dir is writable by the API's uid, so look at what put it there (sudo ls -la $dir), then remove it (sudo rm $Path) and run again: the script writes a new one. overvisor-api reads a token or CA file only at start (an ops-token again before each write), so then restart it on the docker host: cd $($script:AppDir) && docker compose restart overvisor-api"
    }
    # the default cluster's own files are single-file bind mounts (docker-compose.yml): the container keeps the inode it started with
    # (PESTER-01 review F6). Only root can write this directory (Assert-RecordDirsTrusted, X2, checked before this).
    $keep = if ($kind -ceq 'links') { "If the other name is a copy you made with ln, remove that name instead (find it: sudo find / -xdev -samefile $Path) and run again: the file keeps its inode, so the API's mount still shows it. Otherwise " } else { '' }
    throw "$head Only root can write $dir (checked at the start), so root put this there: look at it (sudo ls -la $dir). $($keep)remove it (sudo rm $Path) and run again: the script writes a new one, which is a new inode. overvisor-api mounts $Path as a single file and keeps reading the removed one (after a remint: a revoked token) until it is recreated, so then run on the docker host: cd $($script:AppDir) && docker compose up -d --force-recreate overvisor-api"
}

# Writes $Content to $Path ($Exists: in place, keeping its inode; otherwise a new file) or, with -OwnerAndModeOnly, only
# sets the owner and mode; then checks what the same fd reads back: $Content's sha256 (unless -OwnerAndModeOnly), owner
# $Owner (uid:gid), mode $Mode (octal like 0400) and one link. The content goes over stdin (base64), never on a command line.
function Set-ProtectedFile([string]$Path, [string]$Content, [string]$Owner, [string]$Mode, [bool]$Exists, [switch]$OwnerAndModeOnly) {
    $uid, $gid = $Owner -split ':'
    $prog = "sudo -n timeout 30 python3 -I -c '$($script:FileWritePy)'"
    if ($OwnerAndModeOnly) {
        $r = Invoke-Docker -Command "$prog chown $Path $uid $gid $Mode" -What "docker host: chown/chmod $Path"
    } else {
        $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($Content))
        $act = if ($Exists) { 'install' } else { 'install-new' }
        $r = Invoke-Docker -Command "$prog $act $Path $uid $gid $Mode" -InputText $b64 -What "docker host: write $Path"
        $b64 = $null
    }
    if ($r.Out.Trim() -cnotmatch '^(\d+:\d+:[0-7]{1,4}:\d+) ([0-9a-f]{64})\z') { throw "docker host: no read-back from writing $Path" }
    $got, $hash = $Matches[1], $Matches[2]
    if (-not $OwnerAndModeOnly -and $hash -cne (Get-Sha256Hex $Content)) { throw "the docker host file $Path does not hold what was written (sha256 differs)" }
    $want = "${Owner}:$($Mode.TrimStart('0')):1"
    if ($got -cne $want) { throw "docker host file $Path is $got (uid:gid:mode:links), expected $want" }
}

# What the docker host file and the 1Password item hold: their sha256 (or $null), and whether the file's mode is right.
function Get-SecretState {
    $fileHash = $null; $fileMode = $null
    $f = Get-ProtectedFile $script:TokenFile   # PESTER-01 F1: refuses a symlink, FIFO or hard link
    if ($f) { $fileMode = $f.Mode; $fileHash = $f.Hash }
    $opHash = $null
    if ($script:SecretStore -cne 'OnePassword') { return [pscustomobject]@{ FileHash = $(if ($f) { $f.Hash }); FileMode = $(if ($f) { $f.Mode }); ItemExists = $false; OpHash = $null } }
    $item = Invoke-Op -Arguments @('item', 'get', $script:ItemTitle, '--vault', $script:Vault, '--format', 'json') -AllowFail -What 'op item get'
    if ($item.Exit -eq 0) {
        $r = Invoke-Op -Arguments @('item', 'get', $script:ItemTitle, '--vault', $script:Vault, '--fields', 'label=credential', '--reveal') -AllowFail -What 'op item get --reveal'
        # The item is there but its secret is not readable (an op before 2.30 has no --reveal): never "missing", which
        # would remint a token that is in use.
        if ($r.Exit -ne 0 -or $r.Out -notmatch '^[0-9a-fA-F-]{36}$') { throw '1Password: the item exists, but op does not show a token secret in its credential field. Nothing was done to the token. Check the item, and that op is 2.30 or later (item get --reveal); if the item is no use, archive it and run again.' }
        $opHash = Get-Sha256Hex $r.Out
        $r = $null
    }
    [pscustomobject]@{ FileHash = $fileHash; FileMode = $fileMode; ItemExists = ($item.Exit -eq 0); OpHash = $opHash }
}

# A new file is created (O_CREAT|O_EXCL); an existing one is rewritten in place through an O_NOFOLLOW fd that keeps its
# inode (Set-ProtectedFile, PESTER-01 F1): docker binds this single file into overvisor-api, and a bind mount of a
# file keeps pointing at the old inode, so a replaced file would never reach the running API. The API reads the file
# before every write and picks the new secret up without a restart (review M2).
function Write-TokenFile([string]$Secret, [bool]$Exists) {
    Set-ProtectedFile $script:TokenFile $Secret '10098:10098' '0400' $Exists
}

function Write-OpItem([string]$Secret) {
    $notes = @(
        "overvisor's Proxmox write token (ACT-01) for cluster $($script:ClusterId), minted $(Get-Date -Format 'yyyy-MM-dd') by Set-OvervisorOpsToken.ps1."
        "Lives on the docker host at $($script:TokenFile) (10098:10098 0400, no newline)."
        "Revoke: ssh $($script:PveHost) pveum user token remove $($script:User) $($script:TokenName)"
        "Then: ssh $($script:DockerHost) sudo rm $($script:TokenFile) and restart overvisor-api (writes answer 503 until a new token is installed)."
    ) -join "`n"
    $item = [ordered]@{
        title    = $script:ItemTitle
        category = 'API_CREDENTIAL'
        fields   = @(
            [ordered]@{ id = 'username'; type = 'STRING'; label = 'username'; value = $script:TokenId }
            [ordered]@{ id = 'credential'; type = 'CONCEALED'; label = 'credential'; value = $Secret }
            [ordered]@{ id = 'hostname'; type = 'STRING'; label = 'hostname'; value = "https://$(($script:PveHost -split '@')[-1]):8006" }
            [ordered]@{ id = 'notesPlain'; type = 'STRING'; purpose = 'NOTES'; label = 'notesPlain'; value = $notes }
        )
    }
    $json = $item | ConvertTo-Json -Depth 6 -Compress
    $null = Invoke-Op -Arguments @('item', 'create', '--vault', $script:Vault, '--format', 'json', '-') -InputText $json -What 'op item create'
    $json = $null
    $r = Invoke-Op -Arguments @('item', 'get', $script:ItemTitle, '--vault', $script:Vault, '--fields', 'label=credential', '--reveal') -What 'op item get --reveal'
    $ok = (Get-Sha256Hex $r.Out) -eq (Get-Sha256Hex $Secret)
    $r = $null
    if (-not $ok) { throw 'the 1Password item does not hold the token (sha256 differs)' }
}

function Remove-Token([string]$Why) {
    $r = Invoke-Pve -Words @('pveum', 'user', 'token', 'remove', $script:User, $script:TokenName) -AllowFail
    if ($r.Exit -eq 0) { Write-Warning "Removed token $($script:TokenId) again: $Why" }
    else { Write-Warning "Could NOT remove token $($script:TokenId) after: $Why. Remove it by hand: ssh $($script:PveHost) pveum user token remove $($script:User) $($script:TokenName)" }
}

# Returns $true when the token exists after this step (or would, in a dry run).
function Set-Token([bool]$UserExists) {
    Write-Host '3. Token'
    $tokens = @()
    if ($UserExists) {
        $tokens = ConvertFrom-JsonText (Invoke-Pve -Words @('pveum', 'user', 'token', 'list', $script:User, '--output-format', 'json')).Out 'pveum user token list'
    }
    $tok = @($tokens | Where-Object { (Get-Prop $_ 'tokenid') -eq $script:TokenName })
    $state = Get-SecretState
    $op = $script:SecretStore -ceq 'OnePassword'
    $stores = if ($op) { 'the docker host and 1Password' } else { 'the docker host' }
    $dead = if ($op) { 'the docker host file or 1Password item' } else { 'the docker host file' }
    $reason = $null
    if ($tok.Count -eq 0) { $reason = 'the token does not exist' }
    elseif ([int](Get-Prop $tok[0] 'privsep') -ne 1) { $reason = 'the token exists without privilege separation' }
    elseif (-not $state.FileHash) { $reason = "the token exists but $($script:TokenFile) is missing on the docker host (its secret cannot be read back)" }
    elseif ($op -and -not $state.OpHash) { $reason = 'the token exists but the 1Password item is missing (its secret cannot be read back)' }
    elseif ($op -and $state.FileHash -ne $state.OpHash) { $reason = 'the docker host file and the 1Password item hold different secrets' }

    if (-not $reason) {
        if ($op) { Write-Host '  ok: token exists, privsep 1; docker host file and 1Password item hold the same secret (sha256)' }
        else { Write-Host '  ok: token exists, privsep 1, and so does its file on the docker host (Proxmox never shows a secret again, so the two cannot be compared; if the API refuses the token, remove the file and run again)' }
        if ($state.FileMode -ne '10098:10098:400') {
            Step "fix owner/mode of $($script:TokenFile) (is $($state.FileMode))" {
                Set-ProtectedFile $script:TokenFile '' '10098:10098' '0400' $true -OwnerAndModeOnly
            }
        }
        return $true
    }

    $verb = if ($tok.Count -gt 0) { 'remint' } else { 'mint' }
    Step "$verb token $($script:TokenId) (privsep 1): $reason; write it to $stores" {
        $secret = $null
        $removedOld = $false
        $minted = $false
        try {
            # Inside the try (review L4): if minting fails after the old token is gone, the error says so.
            if ($tok.Count -gt 0) {
                $null = Invoke-Pve -Words @('pveum', 'user', 'token', 'remove', $script:User, $script:TokenName)
                $removedOld = $true
            }
            $comment = "overvisor writes (ACT-01), $(Get-Date -Format 'yyyy-MM-dd')"
            $r = Invoke-Pve -Words @('pveum', 'user', 'token', 'add', $script:User, $script:TokenName, '--privsep', '1', '--comment', $comment, '--output-format', 'json')
            $minted = $true
            $obj = $r.Out | ConvertFrom-Json
            $r = $null
            $full = [string](Get-Prop $obj 'full-tokenid')
            if ($full -ne $script:TokenId) { throw "Proxmox returned token id '$full'" }
            $secret = [string](Get-Prop $obj 'value')
            $obj = $null
            if ($secret -notmatch '^[0-9a-fA-F-]{36}$') { throw 'the token secret is not in the expected UUID form' }
            Write-TokenFile $secret ([bool]$state.FileMode)
            Write-Host "  ok: $($script:TokenFile) on the docker host holds the token (sha256 matches), 10098:10098 0400"
            if ($op -and $state.ItemExists) { $null = Invoke-Op -Arguments @('item', 'delete', $script:ItemTitle, '--vault', $script:Vault, '--archive') -What 'op item delete --archive' }
            if ($op) {
                Write-OpItem $secret
                Write-Host "  ok: 1Password $($script:Vault)/$($script:ItemTitle) holds the token (sha256 matches)"
            }
        } catch {
            $msg = $_.Exception.Message
            if ($minted) {
                Remove-Token $msg
                throw "Token step failed after minting; the token was removed again ($dead may hold that dead secret: run the script again). Cause: $msg"
            }
            if ($removedOld) {
                throw "Token step failed after the old token was removed and before a new one existed: overvisor writes fail (Proxmox no longer knows the token in $($script:TokenFile)) until this script succeeds. Run it again. Cause: $msg"
            }
            throw "Token step failed before anything was changed. Cause: $msg"
        } finally {
            $secret = $null
        }
    }
    return (-not $script:DryRun)
}

function Show-Permissions($Plan, [bool]$TokenExists) {
    Write-Host '4. Effective privileges of the token'
    $want = @(($Plan | ForEach-Object { $_.Role } | Sort-Object -Unique | ForEach-Object { $script:Roles[$_] }) | Sort-Object -Unique)
    if (-not $TokenExists) {
        Write-Host '  the token does not exist yet (dry run); after a real run it will have:'
        $want | ForEach-Object { Write-Host "    $_" }
        return $true
    }
    $j = Invoke-Pve -Words @('pveum', 'user', 'token', 'permissions', $script:User, $script:TokenName, '--output-format', 'json')
    $perm = $j.Out | ConvertFrom-Json -AsHashtable
    $have = [System.Collections.Generic.SortedSet[string]]::new()
    $accessPaths = @()
    foreach ($path in $perm.Keys) {
        # pveum lists every path it knows, also ones where the token has nothing: only a path holding a privilege counts.
        if (($path -eq '/access' -or $path -like '/access/*') -and @($perm[$path].Keys).Count -gt 0) { $accessPaths += $path }
        foreach ($p in $perm[$path].Keys) { $null = $have.Add($p) }
    }
    $have | ForEach-Object { Write-Host "    $_" }
    # What this dry run would give or take away: today the token does not have it yet, or still has it.
    $turn = if ($script:DryRun) { @('SDN.Allocate') } else { @() }
    foreach ($p in $turn) {
        if ($p -in $want -and -not $have.Contains($p)) { Write-Host "  after a real run the token also has: $p" }
        elseif ($p -notin $want -and $have.Contains($p)) { Write-Host "  after a real run the token does not have any more: $p" }
    }
    $missing = @($want | Where-Object { -not $have.Contains($_) -and $_ -notin $turn })
    $extra = @($have | Where-Object { $_ -notin $want -and $_ -notin $turn })
    $bad = @($have | Where-Object { $_ -in $script:Forbidden -or $_ -like 'Realm.*' })
    $pass = ($missing.Count -eq 0 -and $extra.Count -eq 0 -and $bad.Count -eq 0 -and $accessPaths.Count -eq 0)
    if ($missing) { Write-Host "  missing: $($missing -join ', ')" -ForegroundColor Red }
    if ($extra) { Write-Host "  not expected: $($extra -join ', ')" -ForegroundColor Red }
    if ($bad) { Write-Host "  forbidden: $($bad -join ', ')" -ForegroundColor Red }
    if ($accessPaths) { Write-Host "  privileges on /access: $($accessPaths -join ', ')" -ForegroundColor Red }
    if ($pass) { Write-Host "  PASS: $($have.Count) privileges, exactly the expected list" -ForegroundColor Green }
    else { Write-Host '  FAIL' -ForegroundColor Red }
    return $pass
}

# The clusters.json keys for this cluster's write token. Never the secret.
function Show-RegistryFragment {
    $frag = [ordered]@{ ops_token_id = $script:TokenId; ops_token_file = $script:Paths.ContainerFile }
    if ($script:NodeConfig) { $frag.node_config = $true }
    if ($script:SdnConfig) { $frag.sdn_config = $true }
    Write-Host ''
    Write-Host "Add to the entry with ""id"": ""$($script:ClusterId)"" in $($script:BaseDir)/clusters.json on the docker host:"
    Write-Host ($frag | ConvertTo-Json)
    if ($script:Paths.OwnDir) {
        Write-Host "The API container must see docker host:$($script:TokenFile) at $($script:Paths.ContainerFile) (read-only mount of $($script:Paths.Dir) at /run/secrets/pve/$($script:ClusterId); DEPLOY.md)."
    } else {
        Write-Host "Default cluster: docker host:$($script:TokenFile) is already mounted at $($script:Paths.ContainerFile)."
    }
}

function Invoke-Main {
    param([switch]$DryRun, [string]$ClusterId, [string]$PveHost, [switch]$Standalone, [switch]$NodeConfig, [switch]$SdnConfig)
    # Every refusal comes before the first call to a host. Set-Site has checked and set this site's settings.
    if (-not $PSBoundParameters.ContainsKey('ClusterId')) { $ClusterId = $script:DefaultCluster }
    if (-not $PSBoundParameters.ContainsKey('ClusterId') -and -not $ClusterId) { throw '-ClusterId is required (a slug: [a-z][a-z0-9-]{1,30}): no -DefaultCluster is set' }
    $script:Paths = Get-ClusterPaths $ClusterId
    if (-not $PveHost -and $ClusterId -ceq $script:DefaultCluster) { $PveHost = $script:DefaultPveHost }
    if (-not $PveHost) { throw "-PveHost is required for -ClusterId $ClusterId (root@<a node of that cluster>)" }
    if ($PveHost -cnotmatch $script:PveHostRe) { throw "-PveHost '$PveHost' is not user@host" }
    if (-not $script:DockerHost) { throw '-DockerHost is required (user@<the host that runs overvisor>), on the command line or in the settings file' }
    $script:ClusterId = $ClusterId
    $script:TokenFile = $script:Paths.TokenFile
    $script:ItemTitle = $script:Paths.ItemTitle
    $script:DryRun = [bool]$DryRun
    $script:Standalone = [bool]$Standalone
    $script:NodeConfig = [bool]$NodeConfig
    if ($script:NodeConfig) { $script:Roles[$script:NodeRole] = @('Sys.Modify') } else { $script:Roles.Remove($script:NodeRole) }
    $script:SdnConfig = [bool]$SdnConfig
    if ($script:SdnConfig) { $script:Roles[$script:SdnRole] = @('SDN.Allocate') } else { $script:Roles.Remove($script:SdnRole) }
    $script:Identity = $null
    $script:IdentityCa = $null
    $script:Records = $null
    $script:PveHost = $PveHost
    $script:Changes.Clear()
    if ($DryRun) { Write-Host 'DRY RUN: reads and checks only; nothing is changed.' -ForegroundColor Yellow }
    Write-Host "Cluster $ClusterId via $PveHost; $($script:DockerHost) file $($script:TokenFile)$(if ($script:SecretStore -ceq 'OnePassword') { "; 1Password item $($script:Vault)/$($script:ItemTitle)" })"

    $hadSa = Test-Path Env:OP_SERVICE_ACCOUNT_TOKEN
    $sa = $env:OP_SERVICE_ACCOUNT_TOKEN
    try {
        # op must use your own account through the desktop app, not a service account set for other tools.
        if ($hadSa) { Remove-Item Env:OP_SERVICE_ACCOUNT_TOKEN }
        Test-Preflight
        $storage = Get-StoragePlan
        Write-Host "  storages for OvervisorOps: $($storage.Used -join ', ')"
        Write-Host "  ISO/template storages for OvervisorIsoAdmin: $($storage.Iso -join ', ')"
        $plan = Get-AclPlan $storage
        Set-Roles
        $userExists = Set-User
        if ($userExists) { Set-Acls 'user' $script:User $plan }
        else { foreach ($p in $plan) { Step "ACL $($p.Path) $($p.Role) propagate=$($p.Propagate) for user $($script:User)" {} } }
        Set-TokenDir
        $tokenExists = Set-Token $userExists
        if ($tokenExists) { Set-Acls 'token' $script:TokenId $plan }
        else { foreach ($p in $plan) { Step "ACL $($p.Path) $($p.Role) propagate=$($p.Propagate) for token $($script:TokenId)" {} } }
        $pass = Show-Permissions $plan $tokenExists
        if ($pass) {
            Write-Host '5. Cluster-id record on the docker host'
            Set-ClusterRecord
        }
        Write-Host ''
        if ($script:Changes.Count -eq 0) { Write-Host 'Nothing to change.' -ForegroundColor Green }
        else { Write-Host "$($script:Changes.Count) change(s)$(if ($DryRun) { ' would be made' } else { ' made' })." }
        if (-not $pass) { throw 'The token''s effective privileges do not match the expected list (see above).' }
        Show-RegistryFragment
    } finally {
        if ($hadSa) { $env:OP_SERVICE_ACCOUNT_TOKEN = $sa }
        $sa = $null
    }
}

# Run unless dot-sourced (the Pester tests dot-source this file and call the functions with mocks).
if ($MyInvocation.InvocationName -ne '.') {
    $c = $script:CommandLine
    Set-Site (Get-SiteSettings $c ([string]$c['ConfigFile']))
    $run = @{ DryRun = [bool]$c['DryRun']; Standalone = [bool]$c['Standalone']; NodeConfig = [bool]$c['NodeConfig']; SdnConfig = [bool]$c['SdnConfig']; PveHost = [string]$c['PveHost'] }
    if ($c.Contains('ClusterId')) { $run.ClusterId = $c['ClusterId'] }
    Invoke-Main @run
}
