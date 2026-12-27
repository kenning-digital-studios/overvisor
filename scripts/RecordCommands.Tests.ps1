#Requires -Version 7.2
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
# SPDX-License-Identifier: AGPL-3.0-or-later

# PESTER-01 (scope 3): the docker host commands that read, write and guard the cluster-id records are strings that sh runs
# on the docker host. This file runs each script's OWN strings (Get-RecordedClusterIds, Write-ClusterRecordFile,
# Set-ClusterRecord, Assert-RecordDirsTrusted, called for real) under /bin/sh (dash on Debian/Ubuntu) in a temp root,
# through the scripts' own Invoke-Native, and parses the real output with the scripts' own code. Only Invoke-Docker is
# replaced: it drops "sudo -n" and "timeout 30", maps /etc/overvisor to the temp root (and back in what comes out),
# and runs the string with `timeout 20 /bin/sh -c`. No ssh, no real host.
#
# Not root here, so: "root" is this uid (the read compares with os.geteuid(), the write with $(id -u), as under sudo);
# install -d gets no -o 0 -g 0; the trust check's uid is shown as 0. A wrong owner is simulated by making the commands
# expect uid 0 ($script:NotRoot). Linux only (needs /bin/sh, python3, mkfifo).
#   Invoke-Pester ./scripts/RecordCommands.Tests.ps1 -Output Detailed

# No command in this file may run the real sudo, ssh, scp or op (a CI host may have passwordless sudo): PATH starts with stubs of
# them that log the call and exit 97, and the file fails if any ran (PESTER-01 review N-b). Applies to every Describe here.
BeforeAll {
    if (-not $IsLinux) { return }
    $script:GuardBin = Join-Path ([IO.Path]::GetTempPath()) "pm-guard-$([guid]::NewGuid().ToString('N'))"
    $null = New-Item -ItemType Directory $script:GuardBin
    $script:GuardLog = Join-Path $script:GuardBin 'calls.log'
    foreach ($c in 'sudo', 'ssh', 'scp', 'op') {
        $p = Join-Path $script:GuardBin $c
        [IO.File]::WriteAllText($p, "#!/bin/sh`necho ""$c `$*"" >> '$($script:GuardLog)'`nexit 97`n")
        & chmod 0755 $p
    }
    $script:OldPath = $env:PATH
    $env:PATH = "$($script:GuardBin)$([IO.Path]::PathSeparator)$env:PATH"
}
AfterAll {
    if (-not $IsLinux) { return }
    $env:PATH = $script:OldPath
    $ran = if (Test-Path $script:GuardLog) { Get-Content -Raw $script:GuardLog } else { '' }
    Remove-Item -Recurse -Force $script:GuardBin
    if ($ran) { throw "PESTER-01 guard: a test ran a real command: $ran" }
}

# Skipped, visibly, where there is no /bin/sh (Windows); api/tests/test_pester_scripts.py fails on any skip.
Describe 'Record commands of <File>, run by /bin/sh' -Skip:(-not $IsLinux) -ForEach @(
    @{ File = 'New-OvervisorReadToken.ps1' }
    @{ File = 'Set-OvervisorOpsToken.ps1' }
) {
    BeforeAll {
        . "$PSScriptRoot/$File"
        Set-Site @{ DockerHost = 'admin@10.20.0.68'; SecretStore = 'OnePassword'; Vault = 'Infra'; DefaultCluster = 'acme-lab'; DefaultClusterUuid = 'acmelab0clusterid001'; DefaultPveHost = 'root@10.20.0.21' }

        # PESTER-01: no test can reach a real host. Functions win over native commands in PowerShell, so even an
        # Invoke-Native that is not mocked runs these, never /usr/bin/ssh or op (test 'No test reaches a real host').
        function ssh { throw "PESTER-01 guard: a test reached ssh $($args -join ' ')" }
        function scp { throw 'PESTER-01 guard: a test reached scp' }
        function op { throw "PESTER-01 guard: a test reached op $($args -join ' ')" }
        $script:Uid = [string](& id -u)
        $script:Gid = [string](& id -g)
        if ($script:Uid -eq '0') { throw 'run as a normal user: the wrong-owner cases expect root to be someone else' }
        $script:Secret = '9f86d081-secret-content-0e5b'
        $script:Hex = 'c' * 64

        function ConvertTo-Local([string]$Command) {
            $c = $Command
            if ($c.StartsWith('sudo -n timeout 30 ')) { $c = $c.Substring(19) }
            elseif ($c.StartsWith('sudo -n ')) { $c = $c.Substring(8) }
            else { throw "not a sudo command: $Command" }
            if ($c -match '\bsudo\b') { throw "a second sudo in a docker host command (PESTER-01 review N-b): $Command" }
            if ($c.StartsWith('install -d -o 0 -g 0 ')) { $c = 'install -d ' + $c.Substring(21) }   # cannot chown here
            if ($script:NotRoot) { $c = $c.Replace('me = os.geteuid()', 'me = 0').Replace('$(id -u)', '0') }
            if ($script:OtherGroup) { $c = $c.Replace('$(id -g)', '0') }   # root's group is not this directory's group
            $c.Replace('/etc/overvisor', "$($script:Root)/etc/overvisor")
        }
        function ConvertFrom-Local([string]$s) { $s.Replace("$($script:Root)/etc/overvisor", '/etc/overvisor') }

        # Replaces Invoke-Docker: the same command string, run locally by /bin/sh through the script's own Invoke-Native.
        function Invoke-LocalDocker([string]$Command, [string]$InputText, [switch]$AllowFail, [string]$What, [switch]$HasInput) {
            $local = ConvertTo-Local $Command
            # PESTER-01 F1: the file writer's uid gid (10098 or 0) become this uid and gid (not root: fchown to them is
            # what works here); what it reads back shows them as asked again
            $asked = $null
            if ($local -cmatch "' (install|install-new|chown) (\S+) (\d+) (\d+) (0[0-7]+)\z") {
                $asked = "$($Matches[3]):$($Matches[4])"
                $local = $local.Substring(0, $local.Length - $Matches[0].Length) + "' $($Matches[1]) $($Matches[2]) $($script:Uid) $($script:Gid) $($Matches[5])"
            }
            $script:Ran.Add($local)
            if ($script:SkipInstallD -and $local.StartsWith('install -d ')) { return [pscustomobject]@{ Out = ''; Err = ''; Exit = 0 } }
            try {
                $a = @{ Exe = 'timeout'; Arguments = @('20', '/bin/sh', '-c', $local); AllowFail = $AllowFail; What = $What }
                if ($HasInput) { $a.InputText = $InputText }
                $r = Invoke-Native @a
            } catch {
                $msg = ConvertFrom-Local $_.Exception.Message
                $script:Printed.Add($msg)
                throw $msg
            }
            $out = ConvertFrom-Local $r.Out
            if ($asked) { $out = $out -replace "^$($script:Uid):$($script:Gid):", "${asked}:" }
            # "root" is this uid: show it as 0 where the PowerShell side compares with 0 (the trust check, the read-back)
            if (-not $script:NotRoot) {
                if ($Command -ceq $script:TrustCommand) { $out = $out -replace " $($script:Uid):", ' 0:' }
                if ($Command -match 'stat -c %u:%g:%a:%h cluster-id') { $out = $out -replace "^$($script:Uid):$($script:Gid):", '0:0:' }
            }
            $script:Printed.Add($out); $script:Printed.Add((ConvertFrom-Local $r.Err))
            [pscustomobject]@{ Out = $out; Err = (ConvertFrom-Local $r.Err); Exit = $r.Exit }
        }

        function P([string]$p) { "$($script:Root)/etc/overvisor/pve/$p" }
        function New-RecordFile([string]$Rel, [string]$Content, [string]$Mode = '0444') {
            $f = P $Rel
            $null = New-Item -ItemType Directory -Force (Split-Path $f)
            [IO.File]::WriteAllText($f, $Content)
            & chmod $Mode $f
        }
        function Get-Ls([string]$Rel) { @(& ls -A (P $Rel)) }
        # What the operator would see: every exception message, and what the commands printed, never the secret.
        function Assert-SecretNeverShown([string]$Message) {
            $Message | Should -Not -Match ([regex]::Escape($script:Secret))
            foreach ($p in $script:Printed) { $p | Should -Not -Match ([regex]::Escape($script:Secret)) }
        }
    }

    BeforeEach {
        $script:Root = [string](& realpath ([IO.Path]::GetTempPath()))
        $script:Root = "$($script:Root)/pm-rec-$([guid]::NewGuid().ToString('N'))"
        $null = New-Item -ItemType Directory "$($script:Root)/etc/overvisor/pve"
        & chmod 0755 "$($script:Root)/etc/overvisor" "$($script:Root)/etc/overvisor/pve"
        $script:Ran = [System.Collections.Generic.List[string]]::new()
        $script:Printed = [System.Collections.Generic.List[string]]::new()
        $script:NotRoot = $false
        $script:SkipInstallD = $false
        $script:OtherGroup = $false
        Mock Invoke-Docker { Invoke-LocalDocker -Command $Command -InputText $InputText -HasInput:($PesterBoundParameters.ContainsKey('InputText')) -AllowFail:$AllowFail -What $What }
        Mock Invoke-Pve { throw 'no Proxmox host in this file' }
        Mock Invoke-Op { throw 'no 1Password in this file' }
    }
    AfterEach {
        if ($script:Root -and (Test-Path $script:Root)) { & chmod -R u+rwx $script:Root 2>$null; Remove-Item -Recurse -Force $script:Root }
    }

    It 'runs dash' {
        (& readlink -f /bin/sh) | Should -Match '/dash$'
    }

    # ---- the read -----------------------------------------------------------------------------------------------

    It 'read: a regular root 0444 record is read, in .records and in the old place (with its CA line)' {
        New-RecordFile '.records/lab2/cluster-id' "abcdef0123456789abcd`n"
        New-RecordFile 'edge/cluster-id' "standalone:pve`nca-sha256:$($script:Hex)`n"
        New-RecordFile 'cluster-id' "acmelab0clusterid001`n"
        $r = Get-RecordedClusterIds
        $r.Ids['lab2'] | Should -BeExactly 'abcdef0123456789abcd'
        $r.OnDisk.Contains('lab2') | Should -BeTrue
        $r.Ids['edge'] | Should -BeExactly 'standalone:pve'
        $r.Ca['edge'] | Should -BeExactly "ca-sha256:$($script:Hex)"
        $r.Legacy['edge'] | Should -BeExactly '/etc/overvisor/pve/edge/cluster-id'
        $r.Legacy['acme-lab'] | Should -BeExactly '/etc/overvisor/pve/cluster-id'
        $script:Ran[0] | Should -Match '^timeout|^python3 -I -c '
    }

    It 'read: nothing recorded yet is fine (only the given -DefaultClusterUuid)' {
        $r = Get-RecordedClusterIds
        @($r.Ids.Keys) | Should -Be @('acme-lab')
    }

    It 'read: <Name> refuses the run as (<Kind>), naming only the path' -ForEach @(
        @{ Name = 'a symlink to a file holding a secret'; Kind = 'symlink'; Rel = 'lab2/cluster-id'; Setup = { [IO.File]::WriteAllText("$($script:Root)/secret", $script:Secret); $null = New-Item -ItemType Directory (P 'lab2'); & ln -s "$($script:Root)/secret" (P 'lab2/cluster-id') } }
        @{ Name = 'a symlink to /dev/null'; Kind = 'symlink'; Rel = '.records/lab2/cluster-id'; Setup = { $null = New-Item -ItemType Directory -Force (P '.records/lab2'); & ln -s /dev/null (P '.records/lab2/cluster-id') } }
        @{ Name = 'a record directory that is a symlink'; Kind = 'symlink'; Rel = 'lab2/cluster-id'; Setup = { $null = New-Item -ItemType Directory "$($script:Root)/elsewhere"; [IO.File]::WriteAllText("$($script:Root)/elsewhere/cluster-id", $script:Secret); & chmod 0444 "$($script:Root)/elsewhere/cluster-id"; & ln -s "$($script:Root)/elsewhere" (P 'lab2') } }
        @{ Name = 'a FIFO (no hang)'; Kind = 'not-regular'; Rel = 'lab2/cluster-id'; Setup = { $null = New-Item -ItemType Directory (P 'lab2'); & mkfifo (P 'lab2/cluster-id') } }
        @{ Name = 'a directory'; Kind = 'not-regular'; Rel = '.records/lab2/cluster-id'; Setup = { $null = New-Item -ItemType Directory -Force (P '.records/lab2/cluster-id') } }
        @{ Name = 'mode 0644'; Kind = 'not-root-0444'; Rel = 'lab2/cluster-id'; Setup = { New-RecordFile 'lab2/cluster-id' $script:Secret '0644' } }
        @{ Name = 'mode 0400'; Kind = 'not-root-0444'; Rel = '.records/lab2/cluster-id'; Setup = { New-RecordFile '.records/lab2/cluster-id' $script:Secret '0400' } }
        @{ Name = 'two links'; Kind = 'not-root-0444'; Rel = 'lab2/cluster-id'; Setup = { New-RecordFile 'lab2/cluster-id' $script:Secret; & ln (P 'lab2/cluster-id') "$($script:Root)/second-link" } }
        @{ Name = 'another owner (simulated: the read expects uid 0)'; Kind = 'not-root-0444'; Rel = 'lab2/cluster-id'; Setup = { New-RecordFile 'lab2/cluster-id' $script:Secret; $script:NotRoot = $true } }
        @{ Name = '300 bytes'; Kind = 'too-large'; Rel = '.records/lab2/cluster-id'; Setup = { New-RecordFile '.records/lab2/cluster-id' ($script:Secret * 11) } }
        # PESTER-01 review F3 (mutant py-unreadable-skip): an OSError the reader does not expect is a refusal, never "no
        # record". Here: a mode 0000 record, which this uid cannot open (EACCES); as root that would be an I/O error.
        @{ Name = 'a record the reader cannot open (EACCES)'; Kind = 'unreadable'; Rel = '.records/lab2/cluster-id'; Setup = { New-RecordFile '.records/lab2/cluster-id' $script:Secret '0000' } }
    ) {
        & $Setup
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $err = $null
        try { $null = Get-RecordedClusterIds } catch { $err = $_.Exception.Message }
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 10
        $err | Should -BeLike "docker host: /etc/overvisor/pve/$Rel is not a regular root-owned 0444 cluster-id record ($Kind). Nothing was changed.*"
        Assert-SecretNeverShown $err
    }

    It 'read: a regular 0444 record whose content is not a cluster-id is refused without showing it' {
        New-RecordFile 'lab2/cluster-id' "token=$($script:Secret)`n"
        $err = $null
        try { $null = Get-RecordedClusterIds } catch { $err = $_.Exception.Message }
        $err | Should -BeLike 'docker host: the cluster-id record /etc/overvisor/pve/lab2/cluster-id cannot be read (its content is not shown).*'
        $err | Should -Not -Match ([regex]::Escape($script:Secret))
    }

    # CLU-01 X1: the name swapped between the lstat and the open. Runs the script's own reader with os.open wrapped so
    # that the swap happens right before the real open, every time (no timing luck).
    It 'read, X1: a record swapped for <Swap> just before the open is refused as changed-while-read, without blocking (a FIFO is never opened for a blocking read) and without printing what it points to' -ForEach @(
        @{ Swap = 'a symlink to a FIFO'; Mode = 'symlink'; Target = 'fifo' }
        @{ Swap = 'a FIFO'; Mode = 'fifo'; Target = '' }
        @{ Swap = 'a symlink to a file holding a secret'; Mode = 'symlink'; Target = 'secret' }
        # PESTER-01 review F3 (mutant py-devino): another regular 0444 file of this uid, with one link and a good
        # cluster-id in it: only the same-inode check (fstat against the lstat) tells it from the record
        @{ Swap = 'another regular 0444 file holding a cluster-id'; Mode = 'file'; Target = '' }
    ) {
        New-RecordFile 'lab2/cluster-id' "abcdef0123456789abcd`n"
        & mkfifo "$($script:Root)/fifo"
        [IO.File]::WriteAllText("$($script:Root)/secret", $script:Secret)
        $py = $script:RecordReadPy.Replace('/etc/overvisor', "$($script:Root)/etc/overvisor")
        [IO.File]::WriteAllText("$($script:Root)/reader.py", $py)
        [IO.File]::WriteAllText("$($script:Root)/swap.py", @'
import os, sys
reader, target, mode, aux = sys.argv[1:5]
real_open = os.open
def swapping_open(p, flags, *a, **k):
    if p == target:
        os.rename(p, p + ".was")
        if mode == "fifo":
            os.mkfifo(p)
        elif mode == "file":
            with open(p, "w") as f:
                f.write("ffffffffffffffffffff\n")
            os.chmod(p, 0o444)
        else:
            os.symlink(aux, p)
    return real_open(p, flags, *a, **k)
os.open = swapping_open
exec(compile(open(reader).read(), "reader", "exec"), {"__name__": "__main__"})
'@)
        $aux = if ($Target) { "$($script:Root)/$Target" } else { '' }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $out = & timeout 20 python3 -I "$($script:Root)/swap.py" "$($script:Root)/reader.py" (P 'lab2/cluster-id') $Mode $aux 2>&1
        $LASTEXITCODE | Should -Be 0
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 10
        ($out -join "`n") | Should -BeExactly "$(P 'lab2/cluster-id') !changed-while-read"
    }

    # ---- the write ----------------------------------------------------------------------------------------------

    It 'write: a clean record is one regular 0444 file with one link, nothing left behind; it can be replaced in place' {
        Write-ClusterRecordFile 'lab2' 'abcdef0123456789abcd'
        $f = P '.records/lab2/cluster-id'
        (& stat -c '%F %a %h %u' $f) | Should -BeExactly "regular file 444 1 $($script:Uid)"
        [IO.File]::ReadAllText($f) | Should -BeExactly "abcdef0123456789abcd`n"
        Get-Ls '.records/lab2' | Should -Be @('cluster-id')
        (& stat -c '%a' (P '.records')) | Should -BeExactly '755'
        Write-ClusterRecordFile 'lab2' "standalone:pve ca-sha256:$($script:Hex)"
        [IO.File]::ReadAllText($f) | Should -BeExactly "standalone:pve`nca-sha256:$($script:Hex)`n"
        Get-Ls '.records/lab2' | Should -Be @('cluster-id')
        (Get-RecordedClusterIds).Ca['lab2'] | Should -BeExactly "ca-sha256:$($script:Hex)"
    }

    It 'write: <Name> is refused (exit <Code>) and nothing is written' -ForEach @(
        @{ Name = 'a cluster-id that is a symlink to /dev/null'; Code = 3; Msg = 'cluster-id is a symlink'; Setup = { $null = New-Item -ItemType Directory -Force (P '.records/lab2'); & ln -s /dev/null (P '.records/lab2/cluster-id') } }
        @{ Name = 'a cluster-id that is a symlink to a file holding a secret'; Code = 3; Msg = 'cluster-id is a symlink'; Setup = { [IO.File]::WriteAllText("$($script:Root)/secret", $script:Secret); $null = New-Item -ItemType Directory -Force (P '.records/lab2'); & ln -s "$($script:Root)/secret" (P '.records/lab2/cluster-id') } }
        @{ Name = 'a cluster-id that is a FIFO (no hang)'; Code = 5; Msg = 'cluster-id is not a regular root-owned file'; Setup = { $null = New-Item -ItemType Directory -Force (P '.records/lab2'); & mkfifo (P '.records/lab2/cluster-id') } }
        @{ Name = 'a cluster-id with two links'; Code = 5; Msg = 'cluster-id is not a regular root-owned file'; Setup = { New-RecordFile '.records/lab2/cluster-id' "x`n"; & ln (P '.records/lab2/cluster-id') "$($script:Root)/second-link" } }
        @{ Name = 'a cluster-id owned by someone else (simulated)'; Code = 4; Msg = 'is not a directory only root can write'; Setup = { New-RecordFile '.records/lab2/cluster-id' "x`n"; $script:NotRoot = $true } }
        @{ Name = 'a record directory made 0777 after install -d'; Code = 4; Msg = 'is not a directory only root can write'; Setup = { $null = New-Item -ItemType Directory -Force (P '.records/lab2'); & chmod 0777 (P '.records/lab2'); $script:SkipInstallD = $true } }
        @{ Name = 'a record directory made writable by a group other than root''s after install -d (simulated)'; Code = 4; Msg = 'is not a directory only root can write'; Setup = { $null = New-Item -ItemType Directory -Force (P '.records/lab2'); & chmod 0775 (P '.records/lab2'); $script:SkipInstallD = $true; $script:OtherGroup = $true } }
        @{ Name = 'a record directory reached through a symlink'; Code = 4; Msg = 'is not a directory only root can write'; Setup = { $null = New-Item -ItemType Directory -Force (P '.records'), "$($script:Root)/elsewhere"; & chmod 0750 "$($script:Root)/elsewhere"; & ln -s "$($script:Root)/elsewhere" (P '.records/lab2') } }
        @{ Name = 'a planted symlink with a mktemp-like name'; Code = 6; Msg = 'unexpected entries in'; Setup = { $null = New-Item -ItemType Directory -Force (P '.records/lab2'); & ln -s /dev/null (P '.records/lab2/.cluster-id.AbC123') } }
        @{ Name = 'any other entry in the record directory'; Code = 6; Msg = 'unexpected entries in'; Setup = { New-RecordFile '.records/lab2/notes' "x`n" '0644' } }
    ) {
        & $Setup
        $before = @(& find $script:Root -printf '%p %y %m %n\n' | Sort-Object)
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $err = $null
        try { Write-ClusterRecordFile 'lab2' 'abcdef0123456789abcd' } catch { $err = $_.Exception.Message }
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 10
        $err | Should -BeLike "docker host: record the cluster-id failed (exit $Code): *$Msg*"
        $after = @(& find $script:Root -printf '%p %y %m %n\n' | Sort-Object)
        # nothing written: the tree is the same, apart from what install -d made (.records, its lab2) when it ran
        # (install -d -m 0755 follows a symlinked record directory and sets its target to 0755 before pwd -P refuses it:
        # only root can put a symlink in .records (X2), so this is not changed)
        @($after | Where-Object { $_ -notin $before -and $_ -notmatch '/\.records(/lab2)? d 755 |/elsewhere d 755 ' }) | Should -BeNullOrEmpty
        @($after | Where-Object { $_ -match '/\.cluster-id\.' -and $_ -notin $before }) | Should -BeNullOrEmpty
        if (Test-Path "$($script:Root)/secret") { [IO.File]::ReadAllText("$($script:Root)/secret") | Should -BeExactly $script:Secret }
        Assert-SecretNeverShown $err
    }

    # ---- token, ops-token and CA files (PESTER-01 review F1) ------------------------------------------------------------
    # Get-ProtectedFile / Set-ProtectedFile, and each script's own writer (Write-DockerFile / Write-TokenFile), run by
    # /bin/sh in the temp root. /etc/overvisor/pve/lab2 stands for the 10098-writable <cid> directory; a "victim" file
    # outside it for any root-owned file a planted link could point at.

    Context 'token and CA files (F1)' {
        BeforeEach {
            $null = New-Item -ItemType Directory (P 'lab2'); & chmod 0750 (P 'lab2')
            $script:Victim = "$($script:Root)/victim"
            [IO.File]::WriteAllText($script:Victim, "victim`n"); & chmod 0644 $script:Victim
            $script:Tok = '/etc/overvisor/pve/lab2/token'
            function Get-Inode([string]$Rel) { [string](& stat -c '%i' (P $Rel)) }
            function Get-Tree { @(& find $script:Root -printf '%p %y %m %n %s\n' | Sort-Object) }
            function Assert-VictimUntouched {
                [IO.File]::ReadAllText($script:Victim) | Should -BeExactly "victim`n"
                (& stat -c '%a' $script:Victim) | Should -BeExactly '644'
            }
            function Assert-SecretNotOnACommandLine {
                $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($script:Secret))
                foreach ($c in $script:Ran) { $c | Should -Not -Match ([regex]::Escape($script:Secret)); $c | Should -Not -Match ([regex]::Escape($b64)) }
            }
        }

        It 'F1: a new file is created regular, one link, owner and mode as asked; rewritten in place it keeps its inode; a wrong mode is fixed through the fd' {
            Set-ProtectedFile $script:Tok $script:Secret '10098:10098' '0400' $false
            (& stat -c '%F %a %h' (P 'lab2/token')) | Should -BeExactly 'regular file 400 1'
            [IO.File]::ReadAllText((P 'lab2/token')) | Should -BeExactly $script:Secret
            $ino = Get-Inode 'lab2/token'
            & chmod 0600 (P 'lab2/token')   # not root here: the owner needs u+w to open its own file for writing (root does not)
            Set-ProtectedFile $script:Tok 'second-secret-value' '10098:10098' '0400' $true
            Get-Inode 'lab2/token' | Should -BeExactly $ino
            & chmod u+r (P 'lab2/token')
            [IO.File]::ReadAllText((P 'lab2/token')) | Should -BeExactly 'second-secret-value'
            & chmod 0644 (P 'lab2/token')
            Set-ProtectedFile $script:Tok '' '10098:10098' '0400' $true -OwnerAndModeOnly
            (& stat -c '%a %h' (P 'lab2/token')) | Should -BeExactly '400 1'
            Get-Inode 'lab2/token' | Should -BeExactly $ino
            $f = Get-ProtectedFile $script:Tok
            $f.Mode | Should -BeExactly "$($script:Uid):$($script:Gid):400"
            $f.Hash | Should -BeExactly (Get-Sha256Hex 'second-secret-value')
            Get-ProtectedFile '/etc/overvisor/pve/lab2/pve-root-ca.pem' | Should -BeNullOrEmpty
            Assert-SecretNotOnACommandLine
            Assert-SecretNeverShown ''
        }

        It 'F1: the script''s own writer (<_>) creates the file, then rewrites it in place' -ForEach @('first run', 'remint') {
            if ($_ -eq 'remint') { Set-ProtectedFile $script:Tok 'old-secret' '10098:10098' '0400' $false }
            $ino = if ($_ -eq 'remint') { Get-Inode 'lab2/token' } else { $null }
            if ($ino) { & chmod 0600 (P 'lab2/token') }   # not root here: the owner needs u+w to rewrite its own file
            if ($File -match 'Ops') { $script:TokenFile = $script:Tok; Write-TokenFile $script:Secret ($_ -eq 'remint') }
            else { Write-DockerFile $script:Tok $script:Secret '10098:10098' '0400' ($_ -eq 'remint') }
            (& stat -c '%F %a %h' (P 'lab2/token')) | Should -BeExactly 'regular file 400 1'
            if ($ino) { Get-Inode 'lab2/token' | Should -BeExactly $ino }
            Assert-SecretNotOnACommandLine
        }

        It 'F1: <Name> is refused by the inspection (<Kind>), the rewrite and the owner/mode fix; nothing outside is touched' -ForEach @(
            @{ Name = 'a symlink to a root file'; Kind = 'symlink'; Why = 'is a symlink'; Setup = { & ln -s $script:Victim (P 'lab2/token') } }
            @{ Name = 'a symlink to /dev/null'; Kind = 'symlink'; Why = 'is a symlink'; Setup = { & ln -s /dev/null (P 'lab2/token') } }
            @{ Name = 'a FIFO (no hang)'; Kind = 'not-regular'; Why = 'is not a regular file'; Setup = { & mkfifo (P 'lab2/token') } }
            @{ Name = 'a hard link to a root file'; Kind = 'links'; Why = 'has 2 links'; Setup = { & ln $script:Victim (P 'lab2/token') } }
            @{ Name = 'a directory'; Kind = 'not-regular'; Why = 'is not a regular file'; Setup = { $null = New-Item -ItemType Directory (P 'lab2/token') } }
            @{ Name = 'a token directory that is a symlink'; Kind = 'symlink'; Why = 'is in a directory that is a symlink'; Setup = { Remove-Item (P 'lab2'); $null = New-Item -ItemType Directory "$($script:Root)/elsewhere"; [IO.File]::WriteAllText("$($script:Root)/elsewhere/token", "victim`n"); & ln -s "$($script:Root)/elsewhere" (P 'lab2') } }
        ) {
            & $Setup
            $before = Get-Tree
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $e1 = $null; try { $null = Get-ProtectedFile $script:Tok } catch { $e1 = $_.Exception.Message }
            $e1 | Should -BeLike "docker host: /etc/overvisor/pve/lab2/token is not a regular file with one link ($Kind).*"
            $e2 = $null; try { Set-ProtectedFile $script:Tok $script:Secret '10098:10098' '0400' $true } catch { $e2 = $_.Exception.Message }
            # the reason is exact: it tells the operator what is there (PESTER-01's not-root-0444 fault was a wrong reason)
            $e2 | Should -BeLike "docker host: write /etc/overvisor/pve/lab2/token failed (exit 3): /etc/overvisor/pve/lab2/token $Why; root does not write, chown or chmod through it. Nothing was written to it.*"
            $e3 = $null; try { Set-ProtectedFile $script:Tok '' '0:0' '0444' $true -OwnerAndModeOnly } catch { $e3 = $_.Exception.Message }
            $e3 | Should -BeLike "docker host: chown/chmod /etc/overvisor/pve/lab2/token failed (exit 3): /etc/overvisor/pve/lab2/token $Why; root does not write, chown or chmod through it. Nothing was written to it.*"
            $sw.Elapsed.TotalSeconds | Should -BeLessThan 10
            Get-Tree | Should -Be $before
            Assert-VictimUntouched
            if (Test-Path "$($script:Root)/elsewhere/token") { [IO.File]::ReadAllText("$($script:Root)/elsewhere/token") | Should -BeExactly "victim`n" }
            Assert-SecretNeverShown "$e1 $e2 $e3"
        }

        It 'F1: a new file is never created through a dangling symlink planted after the inspection' {
            & ln -s "$($script:Root)/created-by-root" (P 'lab2/token')
            $err = $null; try { Set-ProtectedFile $script:Tok $script:Secret '10098:10098' '0400' $false } catch { $err = $_.Exception.Message }
            $err | Should -BeLike '*/etc/overvisor/pve/lab2/token exists, but it did not when it was inspected*'
            Test-Path "$($script:Root)/created-by-root" | Should -BeFalse
        }

        # The name swapped between the lstat and the open, right before the real open (as for X1). The wrapper also
        # records, at the system-call boundary, the flags of that open and the file's mode at the first write: what
        # O_NOFOLLOW, O_NONBLOCK and O_EXCL are for is that the target is never opened, never blocked on and never
        # reused, which a refusal message alone cannot show (the same-inode check would refuse it anyway).
        It 'F1: a file swapped for <Swap> just before the open is refused by the <Prog>, without blocking, without opening what it points to' -ForEach @(
            @{ Swap = 'a symlink to a root file'; Mode = 'symlink'; Prog = 'rewrite'; Want = 'changed while it was opened' }
            @{ Swap = 'a FIFO'; Mode = 'fifo'; Prog = 'rewrite'; Want = 'changed while it was opened' }
            @{ Swap = 'another regular file'; Mode = 'file'; Prog = 'rewrite'; Want = 'changed while it was opened' }
            @{ Swap = 'a symlink to a root file'; Mode = 'symlink'; Prog = 'owner/mode fix'; Want = 'changed while it was opened' }
            @{ Swap = 'a FIFO'; Mode = 'fifo'; Prog = 'owner/mode fix'; Want = 'changed while it was opened' }
            @{ Swap = 'another regular file'; Mode = 'file'; Prog = 'owner/mode fix'; Want = 'changed while it was opened' }
            @{ Swap = 'a symlink to a root file'; Mode = 'symlink'; Prog = 'inspection'; Want = '!changed-while-read' }
            @{ Swap = 'a FIFO'; Mode = 'fifo'; Prog = 'inspection'; Want = '!changed-while-read' }
            @{ Swap = 'another regular file'; Mode = 'file'; Prog = 'inspection'; Want = '!changed-while-read' }
            @{ Swap = 'a symlink to a root file'; Mode = 'symlink'; Prog = 'creation'; Want = 'appeared while it was created' }
            @{ Swap = 'a regular file planted by uid 10098'; Mode = 'file'; Prog = 'creation'; Want = 'appeared while it was created' }
        ) {
            $tok = P 'lab2/token'
            if ($Prog -ne 'creation') {
                Set-ProtectedFile $script:Tok 'old-secret' '10098:10098' '0400' $false
                & chmod 0600 $tok   # not root here: the owner needs u+w to open its own file for writing (root does not)
            }
            [IO.File]::WriteAllText("$($script:Root)/prog.py", $(if ($Prog -eq 'inspection') { $script:FileInspectPy } else { $script:FileWritePy }))
            [IO.File]::WriteAllText("$($script:Root)/swap.py", @'
import os, sys
prog, target, mode, aux, log = sys.argv[1:6]
real_open = os.open
def note(s):
    with open(log, "a") as f:
        f.write(s + "\n")
def swapping_open(p, flags, *a, **k):
    if p == target:
        note("open nofollow=%d nonblock=%d creat=%d excl=%d" % tuple(int(bool(flags & b)) for b in (os.O_NOFOLLOW, os.O_NONBLOCK, os.O_CREAT, os.O_EXCL)))
        if os.path.lexists(p):
            os.rename(p, p + ".was")
        if mode == "fifo":
            os.mkfifo(p)
        elif mode == "file":
            with open(p, "w") as f:
                f.write("planted\n")
            os.chmod(p, 0o600)
        else:
            os.symlink(aux, p)
    return real_open(p, flags, *a, **k)
os.open = swapping_open
sys.argv = ["-c"] + sys.argv[6:]
exec(compile(open(prog).read(), "prog", "exec"), {"__name__": "__main__"})
'@)
            $log = "$($script:Root)/opens.log"
            $progArgs = @(switch ($Prog) {
                'rewrite' { 'install', $tok, $script:Uid, $script:Gid, '0400' }
                'owner/mode fix' { 'chown', $tok, $script:Uid, $script:Gid, '0400' }
                'creation' { 'install-new', $tok, $script:Uid, $script:Gid, '0400' }
                'inspection' { $tok }
            })
            $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($script:Secret))
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $out = $b64 | & timeout 20 python3 -I "$($script:Root)/swap.py" "$($script:Root)/prog.py" $tok $Mode $script:Victim $log @progArgs 2>&1
            $code = $LASTEXITCODE
            $sw.Elapsed.TotalSeconds | Should -BeLessThan 10
            if ($Prog -eq 'inspection') {
                $code | Should -Be 0
                ($out -join "`n") | Should -BeExactly $Want
            } else {
                $code | Should -Be 3
                ($out -join "`n") | Should -BeExactly "$tok $Want; root does not write, chown or chmod through it. Nothing was written to it."
            }
            $want = if ($Prog -eq 'creation') { 'open nofollow=1 nonblock=1 creat=1 excl=1' } else { 'open nofollow=1 nonblock=1 creat=0 excl=0' }
            (Get-Content $log) | Should -Be @($want)
            if ($Mode -eq 'file') { [IO.File]::ReadAllText($tok) | Should -BeExactly "planted`n" }
            Assert-VictimUntouched
        }

        # The owner and mode are set through the fd before the content: a token file that was 0644 is never 0644 with the
        # new secret in it, not even for a moment. Observed at the first write.
        It 'F1: the rewrite sets owner and mode before it writes the secret' {
            Set-ProtectedFile $script:Tok 'old-secret' '10098:10098' '0400' $false
            & chmod 0644 (P 'lab2/token')
            [IO.File]::WriteAllText("$($script:Root)/prog.py", $script:FileWritePy)
            [IO.File]::WriteAllText("$($script:Root)/spy.py", @'
import os, stat, sys
prog, log = sys.argv[1:3]
real_pwrite = os.pwrite
def spying_pwrite(fd, data, off):
    st = os.fstat(fd)
    with open(log, "a") as f:
        f.write("write at mode %o uid %d\n" % (stat.S_IMODE(st.st_mode), st.st_uid))
    return real_pwrite(fd, data, off)
os.pwrite = spying_pwrite
sys.argv = ["-c"] + sys.argv[3:]
exec(compile(open(prog).read(), "prog", "exec"), {"__name__": "__main__"})
'@)
            $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($script:Secret))
            $out = $b64 | & timeout 20 python3 -I "$($script:Root)/spy.py" "$($script:Root)/prog.py" "$($script:Root)/writes.log" install (P 'lab2/token') $script:Uid $script:Gid '0400' 2>&1
            $LASTEXITCODE | Should -Be 0 -Because ($out -join "`n")
            (Get-Content "$($script:Root)/writes.log") | Should -Be @("write at mode 400 uid $($script:Uid)")
        }
    }

    # ---- the move from the old place (W1), and the trust check (X2) -----------------------------------------------

    It 'move: a passing run moves an old-place record into .records and removes the old file' {
        New-RecordFile 'lab2/cluster-id' "abcdef0123456789abcd`n"
        $script:Records = Get-RecordedClusterIds
        $script:ClusterId = 'lab2'
        $script:Identity = 'abcdef0123456789abcd'
        $script:IdentityCa = $null
        $script:DryRun = $false
        $null = Set-ClusterRecord 6>&1
        Test-Path (P 'lab2/cluster-id') | Should -BeFalse
        [IO.File]::ReadAllText((P '.records/lab2/cluster-id')) | Should -BeExactly "abcdef0123456789abcd`n"
        $r = Get-RecordedClusterIds
        $r.Legacy.Count | Should -Be 0
        $r.OnDisk.Contains('lab2') | Should -BeTrue
    }

    It 'X2: root-owned directories that only root can write pass (.records missing, then present)' {
        { Assert-RecordDirsTrusted } | Should -Not -Throw
        $null = New-Item -ItemType Directory (P '.records'); & chmod 0755 (P '.records')
        { Assert-RecordDirsTrusted } | Should -Not -Throw
    }

    It 'X2: <Name> is refused' -ForEach @(
        @{ Name = '/etc/overvisor/pve group-writable'; D = '/etc/overvisor/pve'; Setup = { & chmod 0775 (P '') } }
        @{ Name = '/etc/overvisor/pve other-writable'; D = '/etc/overvisor/pve'; Setup = { & chmod 0757 (P '') } }
        @{ Name = '/etc/overvisor world-writable'; D = '/etc/overvisor'; Setup = { & chmod 0777 "$($script:Root)/etc/overvisor" } }
        @{ Name = '.records group-writable'; D = '/etc/overvisor/pve/.records'; Setup = { $null = New-Item -ItemType Directory (P '.records'); & chmod 0770 (P '.records') } }
        @{ Name = '.records a symlink'; D = '/etc/overvisor/pve/.records'; Setup = { $null = New-Item -ItemType Directory "$($script:Root)/elsewhere"; & ln -s "$($script:Root)/elsewhere" (P '.records') } }
        @{ Name = '.records a file'; D = '/etc/overvisor/pve/.records'; Setup = { [IO.File]::WriteAllText((P '.records'), 'x') } }
        # PESTER-01 review N-c: the simulation makes every directory someone else's, so the first one refused is /etc/overvisor
        @{ Name = '/etc/overvisor (and pve) owned by someone else (simulated)'; D = '/etc/overvisor'; Setup = { $script:NotRoot = $true } }
        @{ Name = '/etc/overvisor/pve a symlink'; D = '/etc/overvisor/pve'; Setup = { & mv (P '') "$($script:Root)/pve-real"; & ln -s "$($script:Root)/pve-real" "$($script:Root)/etc/overvisor/pve" } }
        @{ Name = '/etc/overvisor/pve missing'; D = '/etc/overvisor/pve'; Setup = { Remove-Item (P '') } }
    ) {
        & $Setup
        { Assert-RecordDirsTrusted } | Should -Throw "docker host: $D is *, but it must be a directory owned by root that only root can write*"
    }
}

# ---- PESTER-01 review F4: the code the token scripts share cannot drift apart silently --------------------------------
# The scripts are standalone (an operator copies one), so the docker host commands and their parsing are duplicated.
# Every block below must be byte-identical in both Proxmox scripts, and those of the second list in the backup server's
# too; a change to one copy fails here, naming the block, and the
# behavioural tests above run against each script separately (so a one-sided change also fails by what it does).
Describe 'Shared code of the token scripts (PESTER-01 review F4)' {
    BeforeAll {
        $script:Parsed = @{}
        foreach ($f in 'New-OvervisorReadToken.ps1', 'Set-OvervisorOpsToken.ps1', 'New-OvervisorPbsToken.ps1') {
            $errs = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot/$f", [ref]$null, [ref]$errs)
            if ($errs) { throw "$f does not parse: $($errs[0])" }
            $blocks = @{}
            foreach ($d in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $blocks["function $($d.Name)"] = $d.Extent.Text }
            foreach ($st in $ast.EndBlock.Statements) {
                if ($st -is [System.Management.Automation.Language.AssignmentStatementAst] -and $st.Left.Extent.Text -like '$script:*') {
                    $k = $st.Left.Extent.Text
                    $blocks[$k] = if ($blocks.ContainsKey($k)) { $blocks[$k] + "`n" + $st.Extent.Text } else { $st.Extent.Text }   # e.g. the CRLF line
                }
            }
            $script:Parsed[$f] = $blocks
        }
    }
    It '<_> is the same in both scripts' -ForEach @(
        # the docker host side: record read (X1), record write (W1), trust check (X2), token/CA files (F1)
        '$script:RecordReadPy', '$script:RecordReadCommand', '$script:TrustCommand', '$script:FileInspectPy', '$script:FileWritePy',
        'function Get-RecordedClusterIds', 'function Write-ClusterRecordFile', 'function Set-ClusterRecord', 'function Assert-RecordDirsTrusted',
        'function Get-ProtectedFile', 'function Set-ProtectedFile', 'function Get-RecordDir', 'function Get-RecordPath',
        # identity (R2, R6, V2) and what the records may hold
        'function Resolve-ClusterIdentity', 'function Get-OldStandaloneRecordText', 'function Get-HostCaSha256',
        '$script:RecordRe', '$script:ClusterIdRe', '$script:CaRe', '$script:ReservedIds', '$script:SiteDefaults', 'function Get-SiteSettings', 'function Set-Site', 'function Use-BaseDir',
        # how commands run, and -DryRun
        'function Invoke-Native', 'function Invoke-Docker', 'function Format-ShWord', 'function Step', 'function Get-Sha256Hex'
    ) {
        $r = $script:Parsed['New-OvervisorReadToken.ps1']; $o = $script:Parsed['Set-OvervisorOpsToken.ps1']
        $r.ContainsKey($_) | Should -BeTrue -Because "$_ must exist in New-OvervisorReadToken.ps1"
        $o.ContainsKey($_) | Should -BeTrue -Because "$_ must exist in Set-OvervisorOpsToken.ps1"
        $r[$_] | Should -BeExactly $o[$_] -Because "$_ is shared: change it in both token scripts (PESTER-01 review F4)"
    }
    It '<_> is the same in New-OvervisorPbsToken.ps1' -ForEach @(
        '$script:FileInspectPy', '$script:FileWritePy', 'function Set-ProtectedFile',
        '$script:ClusterIdRe', '$script:PveHostRe', '$script:RecordRe', '$script:ReservedIds', '$script:SiteDefaults',
        'function Get-SiteSettings', 'function Set-Site', 'function Use-BaseDir',
        'function Invoke-Native', 'function Invoke-Docker', 'function Invoke-Op', 'function Format-ShWord', 'function Step',
        'function Get-Sha256Hex', 'function ConvertFrom-JsonText', 'function Get-Prop', 'function Text'
    ) {
        $r = $script:Parsed['New-OvervisorReadToken.ps1']; $b = $script:Parsed['New-OvervisorPbsToken.ps1']
        $r.ContainsKey($_) | Should -BeTrue
        $b.ContainsKey($_) | Should -BeTrue -Because "$_ must exist in New-OvervisorPbsToken.ps1"
        $b[$_] | Should -BeExactly $r[$_] -Because "$_ is shared: change it in all three token scripts"
    }
}

# ---- Regression: writing through a planted symlink ---------------
# The token and CA files of a cluster other than acme-lab live in /etc/overvisor/pve/<cid>/, which is 10098:10098 0750,
# i.e. writable by uid 10098 (the same adversary as CLU-01 V4/W1/X1). Root overwrites an existing file there with
# `tee <path>` and fixes its owner/mode with `chown`/`chmod <path>`, all of which follow a symlink planted at <path>.
# These run each script's OWN function (Write-TokenFile / Write-DockerFile) under /bin/sh in a temp root, as above.
# Not root here, so chown to 0:0 / 10098:10098 is simulated as a chown to this uid (it is what lets chmod run after it).
Describe 'REVIEW FINDING F1: root follows a symlink planted in the 10098-writable token directory (<File>)' -Skip:(-not $IsLinux) -ForEach @(
    @{ File = 'New-OvervisorReadToken.ps1' }
    @{ File = 'Set-OvervisorOpsToken.ps1' }
) {
    BeforeAll {
        . "$PSScriptRoot/$File"
        Set-Site @{ DockerHost = 'admin@10.20.0.68'; SecretStore = 'OnePassword'; Vault = 'Infra'; DefaultCluster = 'acme-lab'; DefaultClusterUuid = 'acmelab0clusterid001'; DefaultPveHost = 'root@10.20.0.21' }
        function ssh { throw "PESTER-01 guard: a test reached ssh $($args -join ' ')" }
        function scp { throw 'PESTER-01 guard: a test reached scp' }
        function op { throw "PESTER-01 guard: a test reached op $($args -join ' ')" }
        $script:Uid = [string](& id -u)
        $script:Gid = [string](& id -g)
        if ($script:Uid -eq '0') { throw 'run as a normal user' }
        function Invoke-LocalDocker2([string]$Command, [string]$InputText, [switch]$AllowFail, [string]$What) {
            $c = $Command.Replace('sudo -n ', '').Replace('chown 0:0 ', "chown $($script:Uid):$($script:Gid) ").Replace('chown 10098:10098 ', "chown $($script:Uid):$($script:Gid) ")
            $c = $c.Replace('/etc/overvisor', "$($script:Root)/etc/overvisor")
            $a = @{ Exe = 'timeout'; Arguments = @('20', '/bin/sh', '-c', $c); AllowFail = $AllowFail; What = $What }
            if ($PSBoundParameters.ContainsKey('InputText')) { $a.InputText = $InputText }
            Invoke-Native @a
        }
    }
    BeforeEach {
        $script:Root = "$([string](& realpath ([IO.Path]::GetTempPath())))/pm-f1-$([guid]::NewGuid().ToString('N'))"
        $null = New-Item -ItemType Directory "$($script:Root)/etc/overvisor/pve/lab2"
        $script:Victim = "$($script:Root)/victim"     # stands for any root-owned file outside the directory
        [IO.File]::WriteAllText($script:Victim, "victim`n"); & chmod 0644 $script:Victim
        & ln -s $script:Victim "$($script:Root)/etc/overvisor/pve/lab2/$(if ($File -match 'Ops') { 'ops-token' } else { 'token' })"
        Mock Invoke-Docker { if ($PesterBoundParameters.ContainsKey('InputText')) { Invoke-LocalDocker2 -Command $Command -InputText $InputText -AllowFail:$AllowFail -What $What } else { Invoke-LocalDocker2 -Command $Command -AllowFail:$AllowFail -What $What } }
        Mock Invoke-Pve { throw 'no Proxmox host in this file' }
        Mock Invoke-Op { throw 'no 1Password in this file' }
    }
    AfterEach { if (Test-Path $script:Root) { & chmod -R u+rwx $script:Root 2>$null; Remove-Item -Recurse -Force $script:Root } }

    It 'FINDING F1: rewriting an existing token file leaves a file outside the directory alone (content and mode)' {
        $secret = '00000000-fa4e-4000-8000-0000000000f1'
        try {
            if ($File -match 'Ops') {
                $script:TokenFile = '/etc/overvisor/pve/lab2/ops-token'
                Write-TokenFile $secret $true
            } else {
                Write-DockerFile '/etc/overvisor/pve/lab2/token' $secret '10098:10098' '0400' $true
            }
        } catch { }   # the run fails afterwards (stat of the link differs); the damage is done before that
        [IO.File]::ReadAllText($script:Victim) | Should -BeExactly "victim`n" -Because 'root must not write the secret through a symlink planted by uid 10098'
        (& stat -c '%a' $script:Victim) | Should -BeExactly '644' -Because 'root must not chown/chmod through a symlink planted by uid 10098'
    }
    # F2: X2's refusal says the directory must be root:root 0755, but the fix it prints is `chown root:root` and
    # `chmod go-w`. For a directory that is 10098:10098 0750 (the API's uid owns it, which X2 refuses), that gives
    # root:root 0750: uid 10098 can no longer enter /etc/overvisor/pve, and the API loses the per-cluster token and
    # CA files it reads through the directory mount (docker-compose.yml, OVERVISOR_PVE_SECRETS_DIR).
    It 'FINDING F2: following the X2 refusal''s own fix for a 10098:10098 0750 /etc/overvisor/pve gives the root:root 0755 it asks for' {
        & chmod 0755 "$($script:Root)/etc/overvisor"
        & chmod 0750 "$($script:Root)/etc/overvisor/pve"   # owned by this uid, which here stands for 10098 (not root)
        # the trust check's own command, run here; its output mapped back: /etc/overvisor shown as root's, pve as 10098's
        Mock Invoke-Docker {
            $r = Invoke-LocalDocker2 -Command $Command -AllowFail:$AllowFail -What $What
            $out = $r.Out.Replace("$($script:Root)/etc/overvisor", '/etc/overvisor') -replace "(?m)^/etc/overvisor $($script:Uid):", '/etc/overvisor 0:' -replace "(?m)^/etc/overvisor/pve $($script:Uid):", '/etc/overvisor/pve 10098:'
            [pscustomobject]@{ Out = $out; Err = $r.Err; Exit = $r.Exit }
        }
        $err = $null
        try { Assert-RecordDirsTrusted } catch { $err = $_.Exception.Message }
        $err | Should -BeLike 'docker host: /etc/overvisor/pve is owned by uid *, mode 750, but it must be a directory owned by root that only root can write (root:root 0755)*'
        $m = [regex]::Match($err, 'Fix it on the docker host \((.*?)\) and run again')
        $m.Success | Should -BeTrue
        foreach ($c in $m.Groups[1].Value -split '; ') {
            if ($c -match '^sudo chown ') { continue }   # cannot chown here; root:root is what it does on the docker host
            $local = ($c -replace '^sudo ', '').Replace('/etc/overvisor', "$($script:Root)/etc/overvisor")
            & sh -c $local
        }
        (& stat -c '%a' "$($script:Root)/etc/overvisor/pve") | Should -BeExactly '755' -Because 'a root:root 0750 directory locks the API (uid 10098) out of the per-cluster files'
    }
}


# ---- Regression: a new file behind a single-file bind mount -------
# acme-lab's token, pve-root-ca.pem and ops-token are single-file bind mounts into overvisor-api (docker-compose.yml):
# the container keeps the inode it was started with. When the F1 inspection refuses one of them, the refusal says
# "remove it (sudo rm <path>) and run again: the script writes a new one" (and DEPLOY.md: "the next write uses the new
# token"). The new file is a new inode, so the running API keeps the old one (after a remint: a revoked secret) until
# overvisor-api is recreated. The advice for these three paths must say so.
Describe 'REVIEW2 FINDING F6: the refusal of an acme-lab single-file mount says the API must be restarted (<File>)' -Skip:(-not $IsLinux) -ForEach @(
    @{ File = 'New-OvervisorReadToken.ps1' }
    @{ File = 'Set-OvervisorOpsToken.ps1' }
) {
    BeforeAll {
        . "$PSScriptRoot/$File"
        Set-Site @{ DockerHost = 'admin@10.20.0.68'; SecretStore = 'OnePassword'; Vault = 'Infra'; DefaultCluster = 'acme-lab'; DefaultClusterUuid = 'acmelab0clusterid001'; DefaultPveHost = 'root@10.20.0.21' }
        function ssh { throw "PESTER-01 guard: a test reached ssh $($args -join ' ')" }
        function scp { throw 'PESTER-01 guard: a test reached scp' }
        function op { throw "PESTER-01 guard: a test reached op $($args -join ' ')" }
    }
    BeforeEach {
        $script:Root = "$([string](& realpath ([IO.Path]::GetTempPath())))/pm-f6-$([guid]::NewGuid().ToString('N'))"
        $null = New-Item -ItemType Directory "$($script:Root)/etc/overvisor/pve"
        Mock Invoke-Docker {
            if (-not $Command.StartsWith('sudo -n timeout 30 ')) { throw "unexpected: $Command" }
            $c = $Command.Substring(19).Replace('/etc/overvisor', "$($script:Root)/etc/overvisor")
            if ($c -match '\bsudo\b') { throw "a second sudo: $Command" }
            $r = Invoke-Native -Exe 'timeout' -Arguments @('20', '/bin/sh', '-c', $c) -AllowFail:$AllowFail -What $What
            [pscustomobject]@{ Out = $r.Out.Replace("$($script:Root)/etc/overvisor", '/etc/overvisor'); Err = $r.Err; Exit = $r.Exit }
        }
        Mock Invoke-Pve { throw 'no Proxmox host in this file' }
        Mock Invoke-Op { throw 'no 1Password in this file' }
    }
    AfterEach { if (Test-Path $script:Root) { Remove-Item -Recurse -Force $script:Root } }

    It 'FINDING F6: <Name> with a second link is refused, and the advice says to restart overvisor-api after replacing it' -ForEach @(
        @{ Name = 'token' }
        @{ Name = 'pve-root-ca.pem' }
        @{ Name = 'ops-token' }
    ) {
        $f = "$($script:Root)/etc/overvisor/pve/$Name"
        [IO.File]::WriteAllText($f, 'x'); & ln $f "$($script:Root)/backup-link"
        $err = $null
        try { $null = Get-ProtectedFile "/etc/overvisor/pve/$Name" } catch { $err = $_.Exception.Message }
        $err | Should -BeLike "docker host: /etc/overvisor/pve/$Name is not a regular file with one link (links)*"
        $err | Should -Match 'restart|recreate|force-recreate' -Because 'a new file is a new inode; the single-file bind mount keeps the old one'
    }
}

# ---- PESTER-01 review round 2 F7: the writer sets owner and mode through its fd, not by name -------------------------
# The writer checks the file (lstat, open O_NOFOLLOW, fstat: the same inode) and then sets owner and mode. Nothing
# before changed the name AFTER that check, so `os.chown(path)`/`os.chmod(path)` in place of `os.fchown(fd)`/
# `os.fchmod(fd)` (mutant f1w-chown-byname) passed every test. Here the writer's own program runs under /bin/sh with
# a prelude that wraps os.fstat: right after the writer's check of the opened fd, the file is renamed away and a
# symlink to a victim file is planted at its name (what uid 10098 can do in /etc/overvisor/pve/<cid>/). By name, root
# would chmod the victim; through the fd it changes only the file it checked. Owner: this uid (not root here).
Describe 'F7: the writer sets owner and mode through its fd when the name is swapped after its checks (<File>)' -Skip:(-not $IsLinux) -ForEach @(
    @{ File = 'New-OvervisorReadToken.ps1' }
    @{ File = 'Set-OvervisorOpsToken.ps1' }
) {
    BeforeAll {
        . "$PSScriptRoot/$File"
        Set-Site @{ DockerHost = 'admin@10.20.0.68'; SecretStore = 'OnePassword'; Vault = 'Infra'; DefaultCluster = 'acme-lab'; DefaultClusterUuid = 'acmelab0clusterid001'; DefaultPveHost = 'root@10.20.0.21' }
        function ssh { throw "PESTER-01 guard: a test reached ssh $($args -join ' ')" }
        function scp { throw 'PESTER-01 guard: a test reached scp' }
        function op { throw "PESTER-01 guard: a test reached op $($args -join ' ')" }
        $script:Uid = [string](& id -u)
        $script:Gid = [string](& id -g)
        if ($script:Uid -eq '0') { throw 'run as a normal user' }
    }
    BeforeEach {
        $script:Root = "$([string](& realpath ([IO.Path]::GetTempPath())))/pm-f7-$([guid]::NewGuid().ToString('N'))"
        $null = New-Item -ItemType Directory "$($script:Root)/etc/overvisor/pve/lab2"
        $script:Victim = "$($script:Root)/victim"
        [IO.File]::WriteAllText($script:Victim, "victim`n"); & chmod 0644 $script:Victim
        $script:Target = "$($script:Root)/etc/overvisor/pve/lab2/token"
        [IO.File]::WriteAllText($script:Target, "old`n"); & chmod 0600 $script:Target
        # Swaps once, on the first os.fstat (the writer's check of its opened fd); no single quote (sent inside '...').
        $script:Prelude = (@(
            'import os as _o, sys as _s'
            '_fstat = _o.fstat'
            '_done = []'
            'def _swap(fd):'
            '    st = _fstat(fd)'
            '    if not _done:'
            '        _done.append(1)'
            '        _p = _s.argv[2]'
            '        _o.rename(_p, _p + ".moved")'
            "        _o.symlink(`"$($script:Victim)`", _p)"
            '    return st'
            '_o.fstat = _swap'
        ) -join "`n") + "`n"
        $script:Swapped = 0
        Mock Invoke-Docker {
            if (-not $Command.StartsWith('sudo -n timeout 30 python3 -I -c ''import base64, errno, hashlib, os, stat, sys')) { throw "unexpected: $Command" }
            $c = $Command.Substring(19).Replace('/etc/overvisor', "$($script:Root)/etc/overvisor")
            if ($c -match '\bsudo\b') { throw "a second sudo: $Command" }
            $c = $c.Replace("python3 -I -c 'import base64,", "python3 -I -c '$($script:Prelude)import base64,")
            $script:Swapped++
            $a = @{ Exe = 'timeout'; Arguments = @('20', '/bin/sh', '-c', $c); AllowFail = $AllowFail; What = $What }
            if ($PesterBoundParameters.ContainsKey('InputText')) { $a.InputText = $InputText }
            Invoke-Native @a
        }
        Mock Invoke-Pve { throw 'no Proxmox host in this file' }
        Mock Invoke-Op { throw 'no 1Password in this file' }
    }
    AfterEach { if (Test-Path $script:Root) { & chmod -R u+rwx $script:Root 2>$null; Remove-Item -Recurse -Force $script:Root } }

    It 'F7: <Name>: the victim keeps its mode and content; the checked file gets the owner, mode (and content)' -ForEach @(
        @{ Name = 'rewrite in place (install)'; Only = $false }
        @{ Name = 'owner/mode fix-up (chown)'; Only = $true }
    ) {
        $secret = '00000000-fa4e-4000-8000-0000000000f7'
        $owner = "$($script:Uid):$($script:Gid)"
        $err = $null
        try {
            if ($Only) { Set-ProtectedFile '/etc/overvisor/pve/lab2/token' '' $owner '0400' $true -OwnerAndModeOnly }
            else { Set-ProtectedFile '/etc/overvisor/pve/lab2/token' $secret $owner '0400' $true }
        } catch { $err = $_.Exception.Message }
        $script:Swapped | Should -Be 1
        (Get-Item "$($script:Target)").LinkType | Should -BeExactly 'SymbolicLink' -Because 'the swap must have happened during the write'
        [IO.File]::ReadAllText($script:Victim) | Should -BeExactly "victim`n"
        (& stat -c '%a' $script:Victim) | Should -BeExactly '644' -Because 'root must set the mode through its fd, not by a name swapped after its checks'
        $err | Should -BeNullOrEmpty -Because 'the fd the writer checked is the file it changed, so its read-back matches'
        (& stat -c '%a' "$($script:Target).moved") | Should -BeExactly '400' -Because 'the file the writer checked gets the mode'
        [IO.File]::ReadAllText("$($script:Target).moved") | Should -BeExactly $(if ($Only) { "old`n" } else { $secret })
    }
}

# ---- PESTER-01 review round 2 F6: the corrected advice of the F1 refusal --------------------------------------------
# The review's F6 test asks only for a restart/recreate word. The fix also corrected a wrong clause (acme-lab's
# /etc/overvisor/pve is root-only, X2, not "writable by the API's uid") and offers keeping the inode for a second hard
# link; another cluster's directory keeps its advice (10098 can write it) and says the API reads token/CA at start.
Describe 'F6: the F1 refusal names who can write the directory and how the API sees the new file (<File>)' -Skip:(-not $IsLinux) -ForEach @(
    @{ File = 'New-OvervisorReadToken.ps1' }
    @{ File = 'Set-OvervisorOpsToken.ps1' }
) {
    BeforeAll {
        . "$PSScriptRoot/$File"
        Set-Site @{ DockerHost = 'admin@10.20.0.68'; SecretStore = 'OnePassword'; Vault = 'Infra'; DefaultCluster = 'acme-lab'; DefaultClusterUuid = 'acmelab0clusterid001'; DefaultPveHost = 'root@10.20.0.21' }
        function ssh { throw "PESTER-01 guard: a test reached ssh $($args -join ' ')" }
        function scp { throw 'PESTER-01 guard: a test reached scp' }
        function op { throw "PESTER-01 guard: a test reached op $($args -join ' ')" }
    }
    BeforeEach {
        $script:Root = "$([string](& realpath ([IO.Path]::GetTempPath())))/pm-f6b-$([guid]::NewGuid().ToString('N'))"
        $null = New-Item -ItemType Directory "$($script:Root)/etc/overvisor/pve/lab2"
        Mock Invoke-Docker {
            if (-not $Command.StartsWith('sudo -n timeout 30 ')) { throw "unexpected: $Command" }
            $c = $Command.Substring(19).Replace('/etc/overvisor', "$($script:Root)/etc/overvisor")
            if ($c -match '\bsudo\b') { throw "a second sudo: $Command" }
            $r = Invoke-Native -Exe 'timeout' -Arguments @('20', '/bin/sh', '-c', $c) -AllowFail:$AllowFail -What $What
            [pscustomobject]@{ Out = $r.Out.Replace("$($script:Root)/etc/overvisor", '/etc/overvisor'); Err = $r.Err; Exit = $r.Exit }
        }
        Mock Invoke-Pve { throw 'no Proxmox host in this file' }
        Mock Invoke-Op { throw 'no 1Password in this file' }
    }
    AfterEach { if (Test-Path $script:Root) { Remove-Item -Recurse -Force $script:Root } }

    It 'F6: acme-lab''s <Name> (<How>): only root can write the directory; recreate the API<Keep>' -ForEach @(
        @{ Name = 'token'; How = 'links'; Keep = ', or keep the inode' }
        @{ Name = 'ops-token'; How = 'symlink'; Keep = '' }
        @{ Name = 'pve-root-ca.pem'; How = 'symlink'; Keep = '' }
    ) {
        $f = "$($script:Root)/etc/overvisor/pve/$Name"
        if ($How -eq 'links') { [IO.File]::WriteAllText($f, 'x'); & ln $f "$($script:Root)/backup-link" }
        else { [IO.File]::WriteAllText("$($script:Root)/elsewhere", 'x'); & ln -s "$($script:Root)/elsewhere" $f }
        $err = $null
        try { $null = Get-ProtectedFile "/etc/overvisor/pve/$Name" } catch { $err = $_.Exception.Message }
        $err | Should -BeLike "docker host: /etc/overvisor/pve/$Name is not a regular file with one link ($How).*"
        $err | Should -Not -Match "writable by the API's uid" -Because 'X2 guarantees acme-lab''s /etc/overvisor/pve is root-only'
        $err | Should -Match 'Only root can write /etc/overvisor/pve'
        $err | Should -Match 'cd /opt/overvisor && docker compose up -d --force-recreate overvisor-api'
        if ($Keep) { $err | Should -Match "remove that name instead \(find it: sudo find / -xdev -samefile /etc/overvisor/pve/$Name\).*keeps its inode" }
        else { $err | Should -Not -Match 'samefile' -Because 'a symlink has no second name to remove' }
    }

    It 'F6: another cluster''s token keeps its advice: the API''s uid can write that directory; restart the API' {
        $f = "$($script:Root)/etc/overvisor/pve/lab2/token"
        [IO.File]::WriteAllText($f, 'x'); & ln $f "$($script:Root)/backup-link"
        $err = $null
        try { $null = Get-ProtectedFile '/etc/overvisor/pve/lab2/token' } catch { $err = $_.Exception.Message }
        $err | Should -BeLike 'docker host: /etc/overvisor/pve/lab2/token is not a regular file with one link (links).*'
        $err | Should -Match "/etc/overvisor/pve/lab2 is writable by the API's uid"
        $err | Should -Match 'docker compose restart overvisor-api'
        $err | Should -Not -Match 'force-recreate|samefile'
    }
}
