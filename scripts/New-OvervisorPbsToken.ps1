#Requires -Version 7.2
# SPDX-License-Identifier: AGPL-3.0-or-later

<#
.SYNOPSIS
    Creates overvisor's read identity on a Proxmox Backup Server: user, ACLs, token; puts the token and the server's
    certificate on the docker host and prints the site.json entry.

.DESCRIPTION
    Run it on an administrator's computer, once per backup server (PowerShell 7.2 or later; scripts/overvisor-token.sh
    pbs is the same for bash). It uses:
      ssh <PbsHost>       the backup server, as root: proxmox-backup-manager / cat /etc/proxmox-backup/proxy.pem
      ssh <AppHost>       the host that runs overvisor, sudo -n: writes under <BaseDir>/pbs/<ServerId>/ ("local": this computer)
      op                  only with -SecretStore OnePassword: the 1Password CLI, signed in as you (desktop app)

    Everything is read, and every refusal made, before the first change; a second run changes nothing.
      1. User overvisor@pbs (no password).
      2. Its ACL lines, exactly those of docs/PBS-PRIVILEGES.md: DatastoreAudit on each datastore (-Datastore; default all)
         and RemoteAudit on each remote that their sync jobs use. Nothing on /.
      3. docker host directories <BaseDir>/pbs and <BaseDir>/pbs/<ServerId> (0:0 0755).
      4. The server's certificate as cert.pem (0:0 0444). An expired one stops the run.
      5. Token overvisor@pbs!console; its secret goes to the file token (10098:10098 0400) and, with OnePassword, to the
         item overvisor-pbs-token-<ServerId>, both verified by sha256. An existing token is only replaced with -Rotate.
         If anything fails after minting, the token is removed again and the script says so.
      6. The same ACL lines for the token: a token can do only what its user can do as well.
      7. The token's effective privileges must be the ones above and no others.
    Then it prints the entry for "backup_servers" in site.json.

    The secret is never on a command line, never printed and never written anywhere but its destinations.

    -DryRun  every read and check against the real hosts, no change; prints what a run would do.
    -Rotate  replaces the token.
    -Remove  deletes the ACL lines, the token and the user on the backup server. The files on the docker host stay; the
             script says what to do with them.

    A host whose certificate is the one of another -ServerId is refused, and so is a token file without a token on the
    server: a copied command line with the wrong -PbsHost must not replace another server's files.

.EXAMPLE
    pwsh ./scripts/New-OvervisorPbsToken.ps1 -ServerId pbs-a -PbsHost root@10.20.0.44 -AppHost admin@10.20.0.68 -DryRun
    pwsh ./scripts/New-OvervisorPbsToken.ps1 -ServerId pbs-a -PbsHost root@10.20.0.44 -AppHost admin@10.20.0.68 -Datastore vault,copy-s3
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$Rotate,
    [switch]$Remove,
    # Not [Mandatory]: the Pester tests dot-source this file, and a mandatory parameter would prompt. Invoke-Main checks.
    [string]$ServerId,
    [string]$PbsHost,
    [string[]]$Datastore = @(),
    # This site, as in the other token scripts: each can come from the settings file instead (-ConfigFile, or the
    # environment variable OVERVISOR_TOKEN_CONFIG). The command line wins.
    [Alias('AppHost')]
    [string]$DockerHost,           # required: user@address of the host that runs overvisor (ssh, sudo -n), or local
    [ValidateSet('File', 'OnePassword')]
    [string]$SecretStore,          # File (default): only the file on that host; OnePassword: also a 1Password item
    [string]$Vault,                # required with -SecretStore OnePassword
    [string]$BaseDir,              # default /etc/overvisor
    [string]$AppDir,               # default /opt/overvisor (only named in advice)
    [string]$ConfigFile
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# The command line as given: parameters are script-scope variables, and the settings further down use the same names.
$script:CommandLine = @{}
foreach ($k in $PSBoundParameters.Keys) { $script:CommandLine[$k] = $PSBoundParameters[$k] }

# ---- what we want ------------------------------------------------------------------------------------------------------

$script:User = 'overvisor@pbs'
$script:TokenName = 'console'
$script:TokenId = 'overvisor@pbs!console'
$script:ServerCert = '/etc/proxmox-backup/proxy.pem'
$script:DatastoreRe = '^[A-Za-z0-9_][A-Za-z0-9._-]{2,31}\z'
$script:SafeIdRe = '^[A-Za-z0-9_][A-Za-z0-9._-]{1,63}\z'   # any datastore, remote or job the server reports
$script:RolePrivilege = @{ DatastoreAudit = 'Datastore.Audit'; RemoteAudit = 'Remote.Audit' }
$script:ClusterIdRe = '^[a-z][a-z0-9-]{1,30}\z'          # with -cmatch (case-sensitive), like the API's fullmatch
$script:PveHostRe = '^[A-Za-z0-9_][A-Za-z0-9_.-]*@[A-Za-z0-9][A-Za-z0-9.:-]*\z'   # user@host; never an ssh option
$script:ReservedIds = @('cluster-id', 'token', 'ops-token')  # the default cluster's own file names in <BaseDir>/pve
$script:RecordRe = '^[A-Za-z0-9][A-Za-z0-9:._-]{0,79}\z'   # what may be recorded (and written unquoted by the remote sh)

# ---- this site's settings: the code of the other token scripts, so one settings file serves all of them -----------------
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

Set-Site @{}   # defaults, so the functions work when dot-sourced (the tests); the run below sets its own

function Get-PbsPaths([string]$ServerId) {
    if ($ServerId -cnotmatch $script:ClusterIdRe) { throw "-ServerId '$ServerId' is not a slug ([a-z][a-z0-9-]{1,30})" }
    $d = "$($script:BaseDir)/pbs/$ServerId"
    [pscustomobject]@{
        Root           = "$($script:BaseDir)/pbs"
        Dir            = $d
        TokenFile      = "$d/token"
        CertFile       = "$d/cert.pem"
        ItemTitle      = "overvisor-pbs-token-$ServerId"
        ContainerToken = "/run/secrets/pbs/$ServerId/token"
        ContainerCert  = "/run/secrets/pbs/$ServerId/cert.pem"
    }
}

# ---- helpers (as in the other token scripts) ----------------------------------------------------------------------------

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

# proxmox-backup-manager (or another command) on the backup server.
function Invoke-Pbs {
    param([Parameter(Mandatory)][string[]]$Words, [switch]$AllowFail)
    $cmd = ($Words | ForEach-Object { Format-ShWord $_ }) -join ' '
    Invoke-Native -Exe 'ssh' -Arguments @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', $script:PbsHost, $cmd) -AllowFail:$AllowFail -What "$($script:PbsHost): $($Words[0..([Math]::Min(2, $Words.Count - 1))] -join ' ')"
}

function Get-PbsJson([string[]]$Words) {
    $r = Invoke-Pbs -Words (@('proxmox-backup-manager') + $Words + @('--output-format', 'json'))
    $list = ConvertFrom-JsonText $r.Out "$($script:PbsHost): proxmox-backup-manager $($Words[0]) $($Words[1])"
    $list   # one by one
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

# ---- docker host files ---------------------------------------------------------------------------------------------------
# The programs that inspect and write the files, as in the other token scripts, where they are explained: they never
# follow a link. Here only root can write the directories (Get-Directories); the programs are used all the same.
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

# $null when $Path is missing; otherwise Mode (uid:gid:mode) and Hash (sha256). Refuses anything but a regular file with
# one link; never shows its content.
function Get-ServerFile([string]$Path) {
    $r = Invoke-Docker -Command "sudo -n timeout 30 python3 -I -c '$($script:FileInspectPy)' $Path" -What "docker host: inspect $Path"
    $line = $r.Out.Trim()
    if ($line -ceq 'missing') { return $null }
    if ($line -cmatch '^(\d+:\d+:[0-7]{1,4}) ([0-9a-f]{64})\z') { return [pscustomobject]@{ Mode = $Matches[1]; Hash = $Matches[2] } }
    $kind = if ($line -cmatch '^!([a-z-]+)\z') { $Matches[1] } else { 'unexpected answer' }
    throw "docker host: $Path is not a regular file with one link ($kind). Root does not read or write it through a link; nothing was written to it. Look at what put it there (sudo ls -la $($script:Paths.Dir)), remove it (sudo rm $Path) and run again."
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

# No single quote in it: it is sent inside '...'.
$script:DirsCommand = 'for d in /etc/overvisor /etc/overvisor/pbs /etc/overvisor/pbs/*; do if [ -L "$d" ]; then echo "$d symlink"; elif [ -d "$d" ]; then echo "$d $(stat -c %u:%a "$d")"; elif [ -e "$d" ]; then echo "$d not-a-directory"; else echo "$d missing"; fi; done'

# The directories must be root's alone (or missing: Set-Directories makes them), and no other server id may hold this
# server's certificate. Sets $script:DirsMissing and $script:DirsClosed (safe, but the API, uid 10098, cannot get to its files).
function Test-Directories {
    $out = (Invoke-Docker -Command "sudo -n timeout 30 sh -c '$(Use-BaseDir $script:DirsCommand)'" -What "docker host: check $($script:Paths.Root) (ssh, or sudo -n?)").Out
    $state = [ordered]@{}
    foreach ($line in $out -split "`n") { $d, $s = $line.Trim() -split ' ', 2; if ($d) { $state[$d] = $s } }
    if (-not $state.Contains($script:BaseDir)) { throw "docker host: could not check $($script:BaseDir). Nothing was changed." }
    $script:DirsMissing = @()
    $script:DirsClosed = @()
    foreach ($d in $script:BaseDir, $script:Paths.Root, $script:Paths.Dir) {
        $s = if ($state.Contains($d)) { [string]$state[$d] } else { 'missing' }
        if ($s -cmatch '^0:([0-7]{3,4})\z' -and ([Convert]::ToInt32($Matches[1], 8) -band 18) -eq 0) {   # 18 = 0022
            if ($d -cne $script:BaseDir -and ([Convert]::ToInt32($Matches[1], 8) -band 493) -ne 493) { $script:DirsClosed += $d }   # 493 = 0755
            continue
        }
        if ($s -ceq 'missing' -and $d -cne $script:BaseDir) { $script:DirsMissing += $d; continue }
        $fix = if ($s -match '^\d') { "sudo chown root:root $d; sudo chmod 0755 $d" }
        elseif ($s -ceq 'missing') { "sudo install -d -o root -g root -m 0755 $d" }
        else { "make it a real directory by hand; look first: sudo ls -la $($d -replace '/[^/]+$', '')" }
        throw "docker host: $d is $s (uid:mode), but it must be a directory that only root can write (root:root 0755). Nothing was changed. Fix it there ($fix) and run again."
    }
    Write-Host "  docker host: sudo works; only root can write $($script:BaseDir)"
    foreach ($d in $state.Keys) {
        $id = $d -replace '^.*/', ''
        if ($d -cne "$($script:Paths.Root)/$id" -or $id -ceq $script:ServerId -or $id -cnotmatch $script:ClusterIdRe -or $state[$d] -cnotmatch '^0:[0-7]{3,4}\z') { continue }
        $f = Get-ServerFile "$d/cert.pem"
        if ($f -and $f.Hash -ceq (Get-Sha256Hex $script:Cert.Pem)) {
            throw "$($script:PbsHost) is the backup server that is set up as $id ($d/cert.pem holds its certificate), not $($script:ServerId). Nothing was changed. Check -PbsHost and -ServerId."
        }
    }
}

# ---- the certificate ------------------------------------------------------------------------------------------------------

# The DNS names of a certificate (subjectAltName), in its order.
function Get-DnsNames([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate) {
    $names = [System.Collections.Generic.List[string]]::new()
    foreach ($ext in $Certificate.Extensions) {
        if ($ext.Oid.Value -cne '2.5.29.17') { continue }
        $seq = [System.Formats.Asn1.AsnReader]::new($ext.RawData, [System.Formats.Asn1.AsnEncodingRules]::DER).ReadSequence()
        while ($seq.HasData) {
            $tag = $seq.PeekTag()
            if ($tag.TagClass -eq [System.Formats.Asn1.TagClass]::ContextSpecific -and $tag.TagValue -eq 2) {
                $names.Add($seq.ReadCharacterString([System.Formats.Asn1.UniversalTagNumber]::IA5String, $tag).ToLowerInvariant())
            } else { $null = $seq.ReadEncodedValue() }
        }
    }
    , $names.ToArray()
}

# $Text: the server's certificate file. The first certificate in it is the server's own; what follows is its chain.
# Returns Pem, TlsName, Fingerprint, Expires; warns; throws when overvisor could not use it. With -Removing one that cannot
# be used any more is only a warning: taking the access away needs no valid certificate.
function Read-ServerCertificate([string]$Text, [switch]$Removing) {
    $file = "$($script:PbsHost): $($script:ServerCert)"
    $m = [regex]::Match($Text, '-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----')
    if (-not $m.Success) { throw "$file holds no certificate. Nothing was changed." }
    try {
        $c = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($m.Value)
        $dns = Get-DnsNames $c
    } catch { throw "$file holds a certificate that cannot be read. Nothing was changed." }
    $unusable = { param($why) if (-not $Removing) { throw "$file $why Nothing was changed." }; Write-Warning "the backup server $why" }
    $now = [datetime]::UtcNow
    $start, $end = $c.NotBefore.ToUniversalTime(), $c.NotAfter.ToUniversalTime()
    $day = { param($t) $t.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) }
    if ($end -le $now) { & $unusable "holds a certificate that expired on $(& $day $end). Renew it on the backup server first." }
    if ($start -gt $now) { & $unusable "holds a certificate that is valid only from $(& $day $start). Check the clocks." }
    $label = '[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
    $names = @($dns | Where-Object { $_ -cne 'localhost' -and $_ -cmatch "^$label(\.$label)*\z" })
    if ($names.Count -eq 0) { & $unusable 'holds a certificate without a host name of its own (only localhost, addresses or wildcards), so there is no name to check it against.' }
    $cn = $c.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false).ToLowerInvariant()
    $tls = @(@($cn | Where-Object { $_ -cin $names -and $_.Contains('.') }) + @($names | Where-Object { $_.Contains('.') }) + $names + '(none)')[0]
    $hash = $c.GetCertHash([System.Security.Cryptography.HashAlgorithmName]::SHA256)
    if (-not $Removing -and ($end - $now).TotalDays -lt 30) { Write-Warning "the certificate expires on $(& $day $end). After renewing it run this script again." }
    if (-not $Removing -and [Convert]::ToHexString($c.SubjectName.RawData) -cne [Convert]::ToHexString($c.IssuerName.RawData)) {
        Write-Warning 'the certificate is not self-signed. overvisor accepts exactly this one: run this script again after every renewal.'
    }
    [pscustomobject]@{
        Pem         = [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $c.RawData)) + "`n"
        TlsName     = $tls
        Fingerprint = ($hash | ForEach-Object { $_.ToString('X2') }) -join ':'
        Expires     = & $day $end
    }
}

# ---- what is there: every read comes before the first change --------------------------------------------------------------

function Test-Limited($Entry) { (Get-Prop $Entry 'enable') -eq $false -or [long](Get-Prop $Entry 'expire') -gt 0 }

function Read-Acls { $script:Acls = @(Get-PbsJson @('acl', 'list') | Where-Object { (Get-Prop $_ 'ugid_type') -ceq 'user' }) }

function Test-Preflight {
    Write-Host '0. Checking access'
    $v = ((Invoke-Pbs -Words @('proxmox-backup-manager', 'versions')).Out -replace '\s+', ' ').Trim()
    if ($v -cnotmatch 'proxmox-backup-server 4\.') { Write-Warning "$($script:PbsHost) reports '$v'; this script was written against Proxmox Backup Server 4.2" }
    Write-Host "  backup server $($script:ServerId), $($script:PbsHost): $v"
    $script:Cert = Read-ServerCertificate (Invoke-Pbs -Words @('cat', $script:ServerCert)).Out -Removing:$script:Remove
    Write-Host "  certificate: name $($script:Cert.TlsName), SHA-256 $($script:Cert.Fingerprint), valid until $($script:Cert.Expires)"
    Test-Directories
    $script:CertHave = Get-ServerFile $script:Paths.CertFile
    if ($script:CertHave -and $script:CertHave.Hash -cne (Get-Sha256Hex $script:Cert.Pem) -and ($script:Rotate -or $script:Remove)) {
        # without -Remove an unusable certificate stops the run, so that way out alone would be a dead end
        $more = if ($script:Remove) { " If that run refuses the new certificate too (expired, for example), make sure that $($script:PbsHost) is the right server, delete the saved certificate on the docker host (sudo rm $($script:Paths.CertFile)) and run -Remove again." } else { '' }
        throw "$($script:Paths.CertFile) on the docker host holds another certificate than $($script:PbsHost). Nothing was changed. If the certificate was renewed, run this script once without -Rotate or -Remove first; otherwise check -PbsHost.$more"
    }
    if ($script:SecretStore -ceq 'OnePassword') {
        $null = Invoke-Op -Arguments @('vault', 'get', $script:Vault, '--format', 'json') -What "op vault get $($script:Vault)"
        Write-Host "  1Password: vault $($script:Vault) reachable"
    }
    $u = @(Get-PbsJson @('user', 'list') | Where-Object { (Get-Prop $_ 'userid') -ceq $script:User })
    $script:UserExists = $u.Count -gt 0
    if ($script:UserExists -and (Test-Limited $u[0])) { Write-Warning "user $($script:User) is disabled or has an expiry date on the backup server; its token stops working with it" }
    Read-Acls
    $script:TokenExists = $false
    if ($script:UserExists) {
        $tokens = @(Get-PbsJson @('user', 'list-tokens', $script:User))
        $mine = @($tokens | Where-Object { (Get-Prop $_ 'token-name') -ceq $script:TokenName })
        $others = @($tokens | ForEach-Object { [string](Get-Prop $_ 'token-name') } | Where-Object { $_ -cne $script:TokenName } | Sort-Object)
        $script:TokenExists = $mine.Count -gt 0
        if ($script:Remove -and $others) { throw "$($script:User) has other tokens too ($($others -join ', ')), which would be deleted with it. Nothing was changed. Delete those first if nothing uses them." }
        if ($mine -and (Test-Limited $mine[0])) { Write-Warning "token $($script:TokenId) is disabled or has an expiry date on the backup server" }
    }
}

# The ACL lines of docs/PBS-PRIVILEGES.md for these datastores and for the remotes that their sync jobs use. A job with an
# end that the token may not see is left out of the backup server's answers without a word, so it is named here.
function Get-Plan([object[]]$Stores, [object[]]$Jobs, [string[]]$Want) {
    $h = $script:PbsHost
    $have = @($Stores | ForEach-Object { [string](Get-Prop $_ 'name') } | Sort-Object -CaseSensitive)
    foreach ($n in $have) { if ($n -cnotmatch $script:SafeIdRe) { throw "${h}: the backup server reports an unexpected datastore name. Nothing was changed." } }
    if ($have.Count -eq 0) { throw "${h}: the backup server has no datastore. Nothing was changed." }
    foreach ($n in $Want) { if ($n -cnotin $have) { throw "${h}: the backup server has no datastore $n (it has: $($have -join ', ')). Nothing was changed." } }
    $see = @(if ($Want) { $Want | Sort-Object -Unique -CaseSensitive } else { $have })
    $remotes = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($j in $Jobs | Sort-Object { [string](Get-Prop $_ 'id') }) {
        $id, $store, $remote, $other = 'id', 'store', 'remote', 'remote-store' | ForEach-Object { [string](Get-Prop $j $_) }
        foreach ($x in @($id, $store) + @($remote | Where-Object { $_ })) { if ($x -cnotmatch $script:SafeIdRe) { throw "${h}: the backup server reports an unexpected sync job. Nothing was changed." } }
        $ends = @(if ($remote) { $store } else { $store, $other })
        if (-not @($ends | Where-Object { $_ -cin $see })) { continue }
        $out = @($ends | Where-Object { $_ -cnotin $see })
        if ($out) { Write-Warning "sync job $id also uses datastore $($out -join ', '), which is not in the list: overvisor will not see that job." }
        elseif ($remote) { $null = $remotes.Add($remote) }
    }
    foreach ($n in $see) { [pscustomobject]@{ Path = "/datastore/$n"; Role = 'DatastoreAudit' } }
    foreach ($n in $remotes) { [pscustomobject]@{ Path = "/remote/$n"; Role = 'RemoteAudit' } }
}

# May this run go on with the token as it is? Before any change. Sets $script:TokenHave and $script:ItemExists.
function Test-Token {
    $p = $script:Paths
    $script:TokenHave = Get-ServerFile $p.TokenFile
    $script:ItemExists = $false
    $opHash = $null
    if ($script:SecretStore -ceq 'OnePassword') {
        $item = Invoke-Op -Arguments @('item', 'get', $p.ItemTitle, '--vault', $script:Vault, '--format', 'json') -AllowFail -What 'op item get'
        if ($item.Exit -eq 0) {
            $script:ItemExists = $true
            $r = Invoke-Op -Arguments @('item', 'get', $p.ItemTitle, '--vault', $script:Vault, '--fields', 'label=credential', '--reveal') -AllowFail -What 'op item get --reveal'
            if ($r.Exit -ne 0 -or $r.Out -cnotmatch '^[0-9a-fA-F-]{36}\z') { throw "1Password: item $($p.ItemTitle) exists, but op does not show a token secret in its credential field. Check the item, and that op is 2.30 or later (item get --reveal); if the item is no use, archive it and run again." }
            $opHash = Get-Sha256Hex $r.Out
            $r = $null
        }
    }
    if (-not $script:TokenExists) {
        if ($script:TokenHave) { throw "$($p.TokenFile) exists on the docker host, but $($script:PbsHost) has no token $($script:TokenId). Is it another backup server? Nothing was changed. Check -PbsHost; if the token was deleted there or the server was installed anew, remove $($p.TokenFile) and $($p.CertFile) on the docker host and run again." }
        return
    }
    if ($script:Rotate) { return }
    if (-not $script:TokenHave) { throw "$($script:TokenId) exists on $($script:PbsHost), but $($p.TokenFile) does not on the docker host, and a secret cannot be read back. Nothing was changed: another overvisor may use that token. If none does, run again with -Rotate, which replaces it." }
    if ($script:SecretStore -ceq 'OnePassword' -and $opHash -cne $script:TokenHave.Hash) {
        throw "$($script:TokenId) exists on $($script:PbsHost), but the 1Password item $($p.ItemTitle) is missing or holds another secret than $($p.TokenFile). Nothing was changed. Run again with -Rotate to replace the token in both."
    }
}

# ---- the changes ----------------------------------------------------------------------------------------------------------

# Exactly the plan for $Subject: adds what is missing, removes what is not in it.
function Set-Acls([string]$Kind, [string]$Subject, [object[]]$Plan) {
    $mine = @($script:Acls | Where-Object { (Get-Prop $_ 'ugid') -ceq $Subject })
    foreach ($p in $Plan) {
        if ($mine | Where-Object { $_.path -ceq $p.Path -and $_.roleid -ceq $p.Role -and [bool](Get-Prop $_ 'propagate') }) { Write-Host "  ok: $($p.Path) $($p.Role) ($Kind)"; continue }
        Step "ACL $($p.Path) $($p.Role) for $Kind $Subject" {
            $null = Invoke-Pbs -Words @('proxmox-backup-manager', 'acl', 'update', $p.Path, $p.Role, '--auth-id', $Subject, '--propagate', 'true')
        }
    }
    foreach ($m in $mine) {
        if ($Plan | Where-Object { $_.Path -ceq $m.path -and $_.Role -ceq $m.roleid }) { continue }
        Step "remove ACL $($m.path) $($m.roleid) for $Kind $Subject (not in the plan)" {
            $null = Invoke-Pbs -Words @('proxmox-backup-manager', 'acl', 'update', $m.path, $m.roleid, '--auth-id', $Subject, '--delete', 'true')
        }
    }
}

function Set-Directories {
    Write-Host "3. docker host directory $($script:Paths.Dir)"
    foreach ($d in $script:DirsMissing) {
        Step "create directory $d (0:0 0755)" { $null = Invoke-Docker -Command "sudo -n install -d -o 0 -g 0 -m 0755 $d" -What "docker host: create $d" }
    }
    foreach ($d in $script:DirsClosed) {
        Step "set directory $d to 0:0 0755 (the API could not enter it)" { $null = Invoke-Docker -Command "sudo -n install -d -o 0 -g 0 -m 0755 $d" -What "docker host: chmod $d" }
    }
    if (-not $script:DirsMissing -and -not $script:DirsClosed) { Write-Host '  ok: only root can write it' }
}

function Set-Certificate {
    Write-Host "4. The backup server's certificate"
    $f, $have = $script:Paths.CertFile, $script:CertHave
    if (-not $have) { Step "copy the certificate to $f (0:0 0444)" { Set-ProtectedFile $f $script:Cert.Pem '0:0' '0444' $false } }
    elseif ($have.Hash -cne (Get-Sha256Hex $script:Cert.Pem)) {
        Write-Warning "$f holds another certificate than $($script:PbsHost). Go on only if it was renewed: SHA-256 $($script:Cert.Fingerprint)"
        Step "replace $f" { Set-ProtectedFile $f $script:Cert.Pem '0:0' '0444' $true }
    } elseif ($have.Mode -cne '0:0:444') { Step "fix owner/mode of $f (is $($have.Mode))" { Set-ProtectedFile $f '' '0:0' '0444' $true -OwnerAndModeOnly } }
    else { Write-Host "  ok: $f (same sha256, 0:0 0444)" }
}

function Write-OpItem([string]$Secret) {
    $p = $script:Paths
    $item = [ordered]@{
        title    = $p.ItemTitle
        category = 'API_CREDENTIAL'
        fields   = @(
            [ordered]@{ id = 'username'; type = 'STRING'; label = 'username'; value = $script:TokenId }
            [ordered]@{ id = 'credential'; type = 'CONCEALED'; label = 'credential'; value = $Secret }
            [ordered]@{ id = 'hostname'; type = 'STRING'; label = 'hostname'; value = "https://$($script:PbsHost -replace '^.*@', ''):8007" }
            [ordered]@{ id = 'notesPlain'; type = 'STRING'; purpose = 'NOTES'; label = 'notesPlain'; value = "overvisor's token for the backup server $($script:ServerId), minted $(Get-Date -Format 'yyyy-MM-dd') by New-OvervisorPbsToken.ps1. On the docker host at $($p.TokenFile). Revoke: ssh $($script:PbsHost) proxmox-backup-manager user delete-token $($script:User) $($script:TokenName)" }
        )
    }
    $json = $item | ConvertTo-Json -Depth 6 -Compress
    $null = Invoke-Op -Arguments @('item', 'create', '--vault', $script:Vault, '--format', 'json', '-') -InputText $json -What 'op item create'
    $json = $null
    $r = Invoke-Op -Arguments @('item', 'get', $p.ItemTitle, '--vault', $script:Vault, '--fields', 'label=credential', '--reveal') -What 'op item get --reveal'
    $ok = (Get-Sha256Hex $r.Out) -ceq (Get-Sha256Hex $Secret)
    $r = $null
    if (-not $ok) { throw 'the 1Password item does not hold the token (sha256 differs)' }
}

# The secret in the answer of `user generate-token`: "Result: {...}" (it has no --output-format). Nothing of the answer is
# ever in an error.
function Read-NewSecret([string]$Answer) {
    $secret = $null
    try {
        $o = $Answer.Substring($Answer.IndexOf('{')) | ConvertFrom-Json
        if ([string](Get-Prop $o 'tokenid') -ceq $script:TokenId) { $secret = [string](Get-Prop $o 'value') }
    } catch { $secret = $null }
    if ($secret -cnotmatch '^[0-9a-fA-F-]{36}\z') { throw 'the backup server returned an unexpected token' }
    $secret
}

# Does the backup server say that there is no such token? No answer: $false.
function Test-TokenGone {
    $r = Invoke-Pbs -Words @('proxmox-backup-manager', 'user', 'list-tokens', $script:User, '--output-format', 'json') -AllowFail
    if ($r.Exit -ne 0 -or -not $r.Out.StartsWith('[')) { return $false }
    try { $tokens = @($r.Out | ConvertFrom-Json) } catch { return $false }
    -not ($tokens | Where-Object { (Get-Prop $_ 'token-name') -ceq $script:TokenName })
}

function New-Token {
    $p = $script:Paths
    $secret = $null
    $askedOld = $false
    $removedOld = $false
    $minted = $false
    $done = $false
    $why = 'interrupted'
    try {
        if ($script:TokenExists) {
            $askedOld = $true   # from here on the old token may be gone even if the answer is lost
            $null = Invoke-Pbs -Words @('proxmox-backup-manager', 'user', 'delete-token', $script:User, $script:TokenName)
            $removedOld = $true
        }
        $minted = $true   # from here on the token may exist even if the answer is lost
        $r = Invoke-Pbs -Words @('proxmox-backup-manager', 'user', 'generate-token', $script:User, $script:TokenName, '--comment', "overvisor, $(Get-Date -Format 'yyyy-MM-dd')")
        $secret = Read-NewSecret $r.Out
        $r = $null
        Set-ProtectedFile $p.TokenFile $secret '10098:10098' '0400' ([bool]$script:TokenHave)
        Write-Host "  ok: $($p.TokenFile) on the docker host holds the token (sha256 matches), 10098:10098 0400"
        if ($script:SecretStore -ceq 'OnePassword') {
            if ($script:ItemExists) { $null = Invoke-Op -Arguments @('item', 'delete', $p.ItemTitle, '--vault', $script:Vault, '--archive') -What 'op item delete --archive' }
            Write-OpItem $secret
            Write-Host "  ok: 1Password $($script:Vault)/$($p.ItemTitle) holds the token (sha256 matches)"
        }
        $done = $true
    } catch { $why = $_.Exception.Message; throw } finally {   # finally: also on Ctrl-C
        $secret = $null
        if ($askedOld -and -not $removedOld) {   # the answer to the deletion was lost
            if (Test-TokenGone) { $removedOld = $true }
            else { Write-Warning "The token step failed while the old token was being deleted, and it may be gone: then overvisor cannot read $($script:ServerId) until this script succeeds. Run it again with -Rotate. If that run says that there is no such token, remove $($script:Paths.TokenFile) on the docker host and run it again. Cause: $why" }
        }
        if (-not $done -and ($minted -or $removedOld)) {
            $lost = if ($removedOld) { " The old token was deleted: overvisor cannot read $($script:ServerId) until this script succeeds." } else { '' }
            $file = "Remove $($p.TokenFile) on the docker host if it is there (its secret is dead) and run the script again. Cause: $why"
            $deleted = $minted -and (Invoke-Pbs -Words @('proxmox-backup-manager', 'user', 'delete-token', $script:User, $script:TokenName) -AllowFail).Exit -eq 0
            if ($deleted) { Write-Warning "The token step failed after minting; token $($script:TokenId) was removed again.$lost $file" }
            elseif (-not $minted -or (Test-TokenGone)) { Write-Warning "The token step failed before there was a new token.$lost $file" }
            else { Write-Warning "The token step failed after minting and token $($script:TokenId) could NOT be removed. By hand: ssh $($script:PbsHost) proxmox-backup-manager user delete-token $($script:User) $($script:TokenName).$lost Cause: $why" }
        }
    }
}

function Set-Token {
    Write-Host '5. Token'
    $f = $script:Paths.TokenFile
    if ($script:TokenExists -and -not $script:Rotate) {
        Write-Host "  ok: token $($script:TokenId) exists, and so does $f (the backup server never shows a secret again, so the two cannot be compared; if the API is refused, run again with -Rotate)"
        if ($script:TokenHave.Mode -cne '10098:10098:400') { Step "fix owner/mode of $f (is $($script:TokenHave.Mode))" { Set-ProtectedFile $f '' '10098:10098' '0400' $true -OwnerAndModeOnly } }
        return
    }
    Step "$(if ($script:TokenExists) { 'replace' } else { 'create' }) token $($script:TokenId)" { New-Token }
    if (-not $script:DryRun) { $script:TokenExists = $true }
}

# PASS: the plan's privileges and no others. $Permissions: path -> privilege -> propagated.
function Test-Permissions([System.Collections.IDictionary]$Permissions, [object[]]$Plan) {
    $bad = @()
    $n = 0
    foreach ($path in $Permissions.Keys | Sort-Object -CaseSensitive) {
        foreach ($priv in $Permissions[$path].Keys | Sort-Object -CaseSensitive) {
            Write-Host "    $path $priv"
            if ($Plan | Where-Object { $priv -ceq $script:RolePrivilege[$_.Role] -and ($path -ceq $_.Path -or $path.StartsWith("$($_.Path)/", [System.StringComparison]::Ordinal)) }) { $n++ }
            else { $bad += "not expected: $priv on $path" }
        }
    }
    foreach ($p in $Plan) {
        $priv = $script:RolePrivilege[$p.Role]
        if (-not ($Permissions.Contains($p.Path) -and $Permissions[$p.Path].Contains($priv) -and $Permissions[$p.Path][$priv])) { $bad += "missing: $priv on $($p.Path)" }
    }
    foreach ($b in $bad) { Write-Host "  $b" -ForegroundColor Red }
    if ($bad) { Write-Host '  FAIL' -ForegroundColor Red } else { Write-Host "  PASS: $n privileges, all read-only" -ForegroundColor Green }
    $bad.Count -eq 0
}

function Show-Permissions([object[]]$Plan) {
    Write-Host '7. Effective privileges of the token'
    if ($script:DryRun) { Write-Host '  not checked in a dry run'; return $true }
    $r = Invoke-Pbs -Words @('proxmox-backup-manager', 'user', 'permissions', $script:TokenId, '--output-format', 'json')
    try { $perm = $r.Out | ConvertFrom-Json -AsHashtable } catch { throw 'proxmox-backup-manager user permissions did not return JSON' }
    Test-Permissions $perm $Plan
}

# The site.json entry for this server. Never the secret.
function Show-SiteEntry {
    $address = $script:PbsHost -replace '^.*@', ''
    $ip = $null
    $address = if (-not [System.Net.IPAddress]::TryParse($address, [ref]$ip)) { '<its IP address>' } elseif ($ip.AddressFamily -eq 'InterNetworkV6') { "[$ip]" } else { [string]$ip }
    $entry = [ordered]@{
        id         = $script:ServerId
        name       = $script:ServerId
        endpoint   = "https://${address}:8007"
        tls_name   = $script:Cert.TlsName
        cert       = $script:Paths.ContainerCert
        token_id   = $script:TokenId
        token_file = $script:Paths.ContainerToken
        addresses  = @()
    }
    Write-Host ''
    Write-Host "Add this entry to ""backup_servers"": [ ] in $($script:BaseDir)/site.json on the docker host:"
    Write-Host ($entry | ConvertTo-Json -Depth 4)
    if ($entry.endpoint.Contains('<')) { Write-Host "endpoint: put the backup server's IP address in. The API does not start with a name there." }
    Write-Host 'addresses: what the Proxmox storages call this server. On a node, pvesm status lists the storages; the "server" value of each pbs one in /etc/pve/storage.cfg goes here, in quotes, unless it is the endpoint''s address. Without it the guests'' copies cannot be found.'
    Write-Host "In $($script:AppDir)/.env: OVERVISOR_PBS_SECRETS_DIR=$($script:Paths.Root)"
    Write-Host "Then on the docker host: cd $($script:AppDir) && docker compose up -d --force-recreate overvisor-api"
}

function Remove-Identity {
    Write-Host '1. ACL lines'
    # Deleting the user leaves its own ACL lines behind (and before 3.4 the token's too), so they go first, by name.
    foreach ($a in $script:Acls) {
        $who = [string](Get-Prop $a 'ugid')
        if ($who -cne $script:User -and -not $who.StartsWith("$($script:User)!", [System.StringComparison]::Ordinal)) { continue }
        Step "remove ACL $($a.path) $($a.roleid) of $who" { $null = Invoke-Pbs -Words @('proxmox-backup-manager', 'acl', 'update', $a.path, $a.roleid, '--auth-id', $who, '--delete', 'true') }
    }
    Write-Host '2. Token and user'
    if ($script:TokenExists) { Step "delete token $($script:TokenId)" { $null = Invoke-Pbs -Words @('proxmox-backup-manager', 'user', 'delete-token', $script:User, $script:TokenName) } }
    else { Write-Host "  ok: no token $($script:TokenId)" }
    if ($script:UserExists) { Step "delete user $($script:User)" { $null = Invoke-Pbs -Words @('proxmox-backup-manager', 'user', 'remove', $script:User) } }
    else { Write-Host "  ok: no user $($script:User)" }
    if ($script:DryRun) { return }
    Read-Acls
    $left = @($script:Acls | Where-Object { ([string](Get-Prop $_ 'ugid') -split '!')[0] -ceq $script:User }).Count
    if ($left) { throw "$($script:PbsHost) still has $left ACL line(s) of $($script:User): proxmox-backup-manager acl list" }
    if (Get-PbsJson @('user', 'list') | Where-Object { (Get-Prop $_ 'userid') -ceq $script:User }) { throw "$($script:PbsHost) still has the user $($script:User)" }
    Write-Host "  ok: nothing of $($script:User) is left on the backup server"
}

function Invoke-Main {
    param([switch]$DryRun, [switch]$Rotate, [switch]$Remove, [string]$ServerId, [string]$PbsHost, [string[]]$Datastore = @())
    # Every refusal comes before the first call to a host.
    if (-not $ServerId) { throw '-ServerId is required (a slug: [a-z][a-z0-9-]{1,30})' }
    $script:Paths = Get-PbsPaths $ServerId
    if (-not $PbsHost) { throw '-PbsHost is required (root@<the backup server>)' }
    if ($PbsHost -cnotmatch $script:PveHostRe) { throw "-PbsHost '$PbsHost' is not user@host" }
    if (-not $script:DockerHost) { throw '-AppHost is required (user@<the host that runs overvisor>, or local), on the command line or as DockerHost in the settings file' }
    $want = @($Datastore | ForEach-Object { $_ -split ',' })   # pwsh -File passes "vault,copy-s3" as one word
    foreach ($n in $want) { if ($n -cnotmatch $script:DatastoreRe) { throw "-Datastore '$n' is not a datastore name" } }
    if ($Rotate -and $Remove) { throw '-Rotate and -Remove exclude each other' }
    if ($Remove -and $want) { throw '-Datastore is not for -Remove, which removes everything' }
    $script:ServerId = $ServerId
    $script:PbsHost = $PbsHost
    $script:DryRun = [bool]$DryRun
    $script:Rotate = [bool]$Rotate
    $script:Remove = [bool]$Remove
    $script:Changes.Clear()
    if ($DryRun) { Write-Host 'DRY RUN: reads and checks only; nothing is changed.' -ForegroundColor Yellow }
    Write-Host "Backup server $ServerId via $PbsHost; docker host $($script:DockerHost), file $($script:Paths.TokenFile)$(if ($script:SecretStore -ceq 'OnePassword') { "; 1Password item $($script:Vault)/$($script:Paths.ItemTitle)" })"

    $hadSa = Test-Path Env:OP_SERVICE_ACCOUNT_TOKEN
    $sa = $env:OP_SERVICE_ACCOUNT_TOKEN
    try {
        # op must use your own account through the desktop app, not a service account set for other tools.
        if ($hadSa) { Remove-Item Env:OP_SERVICE_ACCOUNT_TOKEN }
        Test-Preflight
        $pass = $true
        if ($Remove) { Remove-Identity }
        else {
            # without --sync-direction all the push jobs are left out
            $plan = @(Get-Plan @(Get-PbsJson @('datastore', 'list')) @(Get-PbsJson @('sync-job', 'list', '--sync-direction', 'all')) $want)
            Test-Token
            Write-Host '1. User'
            if ($script:UserExists) { Write-Host "  ok: user $($script:User)" }
            else { Step "create user $($script:User) (no password)" { $null = Invoke-Pbs -Words @('proxmox-backup-manager', 'user', 'create', $script:User, '--comment', "overvisor read identity, created $(Get-Date -Format 'yyyy-MM-dd')") } }
            Write-Host '2. ACLs of the user'
            Set-Acls 'user' $script:User $plan
            Set-Directories
            Set-Certificate
            Set-Token
            Write-Host '6. ACLs of the token'
            # a new token has none: deleting the old one took its lines along
            if (-not $DryRun) { Read-Acls } elseif ($Rotate) { $script:Acls = @() }
            Set-Acls 'token' $script:TokenId $plan
            $pass = Show-Permissions $plan
        }
        Write-Host ''
        if ($script:Changes.Count -eq 0) { Write-Host 'Nothing to change.' -ForegroundColor Green }
        else { Write-Host "$($script:Changes.Count) change(s)$(if ($DryRun) { ' would be made' } else { ' made' })." }
        if (-not $pass) { throw "the token's effective privileges are not what they must be (see above)" }
        if (-not $Remove) { Show-SiteEntry; return }
        Write-Host "On the docker host, by hand: take $ServerId out of ""backup_servers"" in $($script:BaseDir)/site.json (and, if it was the last one, OVERVISOR_PBS_SECRETS_DIR out of $($script:AppDir)/.env), run docker compose up -d --force-recreate overvisor-api in $($script:AppDir), then sudo rm -r $($script:Paths.Dir)"
        if ($script:SecretStore -ceq 'OnePassword') { Write-Host "The 1Password item $($script:Vault)/$($script:Paths.ItemTitle) holds a dead secret: archive it." }
    } finally {
        if ($hadSa) { $env:OP_SERVICE_ACCOUNT_TOKEN = $sa }
        $sa = $null
    }
}

# Dot-sourced (the tests): define only.
if ($MyInvocation.InvocationName -ne '.') {
    $c = $script:CommandLine
    Set-Site (Get-SiteSettings $c ([string]$c['ConfigFile']))
    Invoke-Main -DryRun:$DryRun -Rotate:$Rotate -Remove:$Remove -ServerId $ServerId -PbsHost $PbsHost -Datastore $Datastore
}
