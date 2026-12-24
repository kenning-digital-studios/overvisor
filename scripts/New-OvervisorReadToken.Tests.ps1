#Requires -Version 7.2
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
# SPDX-License-Identifier: AGPL-3.0-or-later

# Pester tests for New-OvervisorReadToken.ps1, with mocks only: Invoke-Native is replaced by a fake cluster node
# (pveum, pvesh, cat), docker host (sudo, base64, install, tee) and op that keep state, so a run, a second run, a dry run
# and failures can be checked end to end. Nothing here talks to a real host.
#   Invoke-Pester ./scripts/New-OvervisorReadToken.Tests.ps1 -Output Detailed

BeforeAll {
    . $PSScriptRoot/New-OvervisorReadToken.ps1
    $script:TestSite = @{ DockerHost = 'admin@10.20.0.68'; SecretStore = 'OnePassword'; Vault = 'Infra'; DefaultCluster = 'acme-lab'; DefaultClusterUuid = 'acmelab0clusterid001'; DefaultPveHost = 'root@10.20.0.21' }
    Set-Site $script:TestSite

    # PESTER-01: no test can reach a real host. Functions win over native commands in PowerShell, so even an
    # Invoke-Native that is not mocked runs these, never /usr/bin/ssh or op (test 'No test reaches a real host').
    function ssh { throw "PESTER-01 guard: a test reached ssh $($args -join ' ')" }
    function scp { throw 'PESTER-01 guard: a test reached scp' }
    function op { throw "PESTER-01 guard: a test reached op $($args -join ' ')" }

    $script:FakeSecret = '11111111-fa4e-4000-8000-000000000001'
    $script:PveTarget = 'root@10.0.0.31'
    $script:DockerTarget = 'admin@10.20.0.68'

    # A real self-signed certificate, so the script's PEM parsing and fingerprint run for real.
    $rsa = [System.Security.Cryptography.RSA]::Create(2048)
    $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        'CN=Proxmox Virtual Environment, OU=fake, O=PVE Cluster Manager CA', $rsa,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $cert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddYears(10))
    $b64 = [Convert]::ToBase64String($cert.RawData)
    $lines = for ($i = 0; $i -lt $b64.Length; $i += 64) { $b64.Substring($i, [Math]::Min(64, $b64.Length - $i)) }
    $script:FakePem = "-----BEGIN CERTIFICATE-----`n$($lines -join "`n")`n-----END CERTIFICATE-----`n"
    $script:FakeFingerprint = ([System.Security.Cryptography.SHA256]::HashData($cert.RawData) | ForEach-Object { $_.ToString('X2') }) -join ':'
    $req2 = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        'CN=Other CA', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $b64b = [Convert]::ToBase64String($req2.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddYears(1)).RawData)
    $script:OtherPem = "-----BEGIN CERTIFICATE-----`n$b64b`n-----END CERTIFICATE-----`n"

    function Split-ShWords([string]$s) {
        $words = [System.Collections.Generic.List[string]]::new()
        $cur = [System.Text.StringBuilder]::new(); $inq = $false; $any = $false
        for ($i = 0; $i -lt $s.Length; $i++) {
            $c = $s[$i]
            if ($inq) { if ($c -eq "'") { $inq = $false } else { [void]$cur.Append($c) }; continue }
            if ($c -eq "'") { $inq = $true; $any = $true; continue }
            if ($c -eq '\' -and $i + 1 -lt $s.Length) { [void]$cur.Append($s[++$i]); $any = $true; continue }
            if ($c -eq ' ') { if ($cur.Length -or $any) { $words.Add($cur.ToString()); [void]$cur.Clear(); $any = $false }; continue }
            [void]$cur.Append($c); $any = $true
        }
        if ($cur.Length -or $any) { $words.Add($cur.ToString()) }
        , $words.ToArray()
    }

    function Get-Opt([string[]]$w, [string]$name) {
        $i = [array]::IndexOf($w, $name)
        if ($i -ge 0 -and $i + 1 -lt $w.Count) { $w[$i + 1] } else { $null }
    }

    function New-World {
        @{
            ClusterStatus = @(
                @{ type = 'cluster'; id = 'cluster'; name = 'lab2'; 'cluster-id' = 'abcdef0123456789abcd'; nodes = 2; quorate = 1; version = 3 }
                @{ type = 'node'; id = 'node/lab2-b'; name = 'lab2-b'; nodeid = 2; ip = '10.0.0.32'; online = 1; local = 0 }
                @{ type = 'node'; id = 'node/lab2-a'; name = 'lab2-a'; nodeid = 1; ip = '10.0.0.31'; online = 1; local = 1 }
            )
            CaPem      = $script:FakePem
            Roles      = @{ PVEAuditor = 'Datastore.Audit,Mapping.Audit,Pool.Audit,SDN.Audit,Sys.Audit,VM.Audit,VM.GuestAgent.Audit' }
            Users      = @('root@pam')
            Acls       = [System.Collections.Generic.List[object]]::new()
            Tokens     = @{}
            Dirs       = @{ '/etc/overvisor' = '0:0:755'; '/etc/overvisor/pve' = '0:0:755' }
            DirStates = @{}   # X2: path -> what the trust check prints instead (e.g. 'symlink', '10098:755')
            Files      = @{}           # path -> @{ Content; Mode; Inplace }
            OpItems    = @{}           # title -> credential
            Calls      = [System.Collections.Generic.List[object]]::new()
            FailOn     = $null
            ExtraPriv  = $null
            SaSeen     = [System.Collections.Generic.List[string]]::new()
            # the docker host's recorded cluster-ids (re-review R2/R6): cid -> identity; acme-lab's file is
            # /etc/overvisor/pve/cluster-id, the others' /etc/overvisor/pve/<cid>/cluster-id
            Records    = @{}
            RecordCa   = @{}   # cid -> ca-sha256:<hex>, the second line of a standalone node's record (V2)
            RecordLinks= @{}   # cids whose cluster-id is a symlink (V4)
            LinkAtWrite = $false   # a symlink planted between the read and the write (V4); the fake write reads it
            LegacyRecords = @{}   # cid -> value (or @{ Bad = '<kind>' }) of a record in the old place (W1)
            LegacyCa      = @{}
            RecordBad     = @{}   # cid -> kind (not-regular, not-root-0444, ...) of a record in .records (W1)
        }
    }

    function Invoke-FakePve([string[]]$Words, $InputText) {
        $W = $script:World
        $ok = { param($out) [pscustomobject]@{ Out = [string]$out; Err = ''; Exit = 0 } }
        $j = { param($o) & $ok (ConvertTo-Json -InputObject $o -Depth 10 -Compress) }
        $cmd = $Words -join ' '
        switch -regex ($cmd) {
            '^pveversion$' { return & $ok 'pve-manager/9.3.1/2f5a3c1b (running kernel: 6.14.11-2-pve)' }
            '^pvesh get /cluster/status --output-format json$' { return & $j @($W.ClusterStatus) }
            '^cat /etc/pve/pve-root-ca.pem$' { return & $ok $W.CaPem }
            '^pveum user list ' { return & $j @($W.Users | ForEach-Object { @{ userid = $_; enable = 1 } }) }
            '^pveum user add ' { $W.Users += $Words[3]; return & $ok '' }
            '^pveum acl list ' { return & $j @($W.Acls) }
            '^pveum acl modify ' {
                $type = if (Get-Opt $Words '--users') { 'user' } else { 'token' }
                $ugid = if ($type -eq 'user') { Get-Opt $Words '--users' } else { Get-Opt $Words '--tokens' }
                if ($type -eq 'token' -and -not $W.Tokens.ContainsKey(($ugid -split '!')[1])) { return [pscustomobject]@{ Out = ''; Err = 'no such token'; Exit = 255 } }
                foreach ($e in @($W.Acls | Where-Object { $_.path -eq $Words[3] -and $_.roleid -eq (Get-Opt $Words '--roles') -and $_.ugid -eq $ugid -and $_.type -eq $type })) { [void]$W.Acls.Remove($e) }
                $W.Acls.Add([pscustomobject]@{ path = $Words[3]; roleid = (Get-Opt $Words '--roles'); type = $type; ugid = $ugid; propagate = [int](Get-Opt $Words '--propagate') })
                return & $ok ''
            }
            '^pveum acl delete ' {
                $ugid = (Get-Opt $Words '--users') ?? (Get-Opt $Words '--tokens')
                foreach ($e in @($W.Acls | Where-Object { $_.path -eq $Words[3] -and $_.roleid -eq (Get-Opt $Words '--roles') -and $_.ugid -eq $ugid })) { [void]$W.Acls.Remove($e) }
                return & $ok ''
            }
            '^pveum user token list ' { return & $j @($W.Tokens.Keys | ForEach-Object { @{ tokenid = $_; privsep = $W.Tokens[$_].privsep } }) }
            '^pveum user token add ' {
                if ($W.FailOn -eq 'token add') { return [pscustomobject]@{ Out = ''; Err = 'boom'; Exit = 1 } }
                $W.Tokens[$Words[5]] = @{ privsep = [int](Get-Opt $Words '--privsep') }
                return & $j @{ 'full-tokenid' = "$($Words[4])!$($Words[5])"; info = @{ privsep = 1 }; value = $script:FakeSecret }
            }
            '^pveum user token remove ' {
                $W.Tokens.Remove($Words[5])
                foreach ($e in @($W.Acls | Where-Object { $_.type -eq 'token' -and $_.ugid -eq "$($Words[4])!$($Words[5])" })) { [void]$W.Acls.Remove($e) }
                return & $ok ''
            }
            '^pveum user token permissions ' {
                $perm = @{}
                foreach ($a in @($W.Acls | Where-Object { $_.type -eq 'token' -and $_.ugid -eq "$($Words[4])!$($Words[5])" })) {
                    if (-not $perm.ContainsKey($a.path)) { $perm[$a.path] = @{} }
                    foreach ($p in ($W.Roles[$a.roleid] -split ',')) { $perm[$a.path][$p] = $a.propagate }
                }
                if ($W.ExtraPriv) { $perm['/'][$W.ExtraPriv] = 1 }
                return & $j $perm
            }
        }
        throw "fake pve: unexpected command: $cmd"
    }

    function Invoke-FakeDocker([string]$cmd, $InputText) {
        $W = $script:World
        $ok = { param($out) [pscustomobject]@{ Out = [string]$out; Err = ''; Exit = 0 } }
        $fail = { param($err) [pscustomobject]@{ Out = ''; Err = $err; Exit = 1 } }
        $decode = { param($t) [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($t.Trim())) }
        switch -regex ($cmd) {
            # X2: owner and mode of /etc/overvisor, /etc/overvisor/pve and .records (Dirs, or DirStates for odd ones).
            '^sudo -n timeout 30 sh -c .for d in /etc/overvisor /etc/overvisor/pve /etc/overvisor/pve/\.records; do ' {
                $lines = foreach ($d in '/etc/overvisor', '/etc/overvisor/pve', '/etc/overvisor/pve/.records') {
                    if ($W.DirStates.ContainsKey($d)) { "$d $($W.DirStates[$d])" }
                    elseif ($W.Dirs.ContainsKey($d)) { $u, $g, $m = $W.Dirs[$d] -split ':'; "$d ${u}:$m" }
                    else { "$d missing" }
                }
                return & $ok ($lines -join "`n")
            }
            '^sudo -n sh -c .if \[ -d (/etc/overvisor/pve/[a-z0-9-]+) \]' {
                if ($W.Dirs.ContainsKey($Matches[1])) { return & $ok $W.Dirs[$Matches[1]] }
                return & $ok 'missing'
            }
            '^sudo -n install -d -o 10098 -g 10098 -m 0750 (/etc/overvisor/pve/[a-z0-9-]+)$' { $W.Dirs[$Matches[1]] = '10098:10098:750'; return & $ok '' }
            # the docker host's cluster-id records (W1: in .records/<cid>, root-only; old places are read too and moved).
            '^sudo -n timeout 30 python3 -I -c .import errno, glob, os, stat, sys\nbase = "/etc/overvisor/pve"\n' {
                $legacyPath = { param($k) if ($k -eq 'acme-lab') { '/etc/overvisor/pve/cluster-id' } else { "/etc/overvisor/pve/$k/cluster-id" } }
                $lines = @(
                    foreach ($k in @($W.LegacyRecords.Keys | Sort-Object)) {
                        $v = $W.LegacyRecords[$k]
                        if ($v -is [hashtable]) { "$(& $legacyPath $k) !$($v.Bad)" }
                        else { "$(& $legacyPath $k) ok $v$(if ($W.LegacyCa[$k]) { " $($W.LegacyCa[$k])" }) " }
                    }
                    foreach ($k in @(@($W.Records.Keys) + @($W.RecordLinks.Keys) + @($W.RecordBad.Keys) | Sort-Object -Unique)) {
                        $p = "/etc/overvisor/pve/.records/$k/cluster-id"
                        if ($W.RecordLinks.ContainsKey($k)) { "$p !symlink" }
                        elseif ($W.RecordBad.ContainsKey($k)) { "$p !$($W.RecordBad[$k])" }
                        else { "$p ok $($W.Records[$k])$(if ($W.RecordCa[$k]) { " $($W.RecordCa[$k])" }) " }
                    }
                )
                return & $ok ($lines -join "`n")
            }
            '^sudo -n install -d -o 0 -g 0 -m 0755 /etc/overvisor/pve/\.records (/etc/overvisor/pve/\.records/[a-z0-9-]+)$' {
                $W.Dirs['/etc/overvisor/pve/.records'] = '0:0:755'
                $W.Dirs[$Matches[1]] = '0:0:755'
                return & $ok ''
            }
            # W1: checks the directory, refuses a symlinked or non-regular cluster-id, then mktemp, chmod 0444, mv -T.
            '^sudo -n sh -c .cd (/etc/overvisor/pve/\.records/([a-z][a-z0-9-]{1,30})) && if \[ -L cluster-id \]; then echo "cluster-id is a symlink" >&2; exit 3; fi && .* && t=\$\(mktemp \.cluster-id\.XXXXXX\) && printf "%s\\n" (\S+)(?: (ca-sha256:[0-9a-f]{64}))? > "\$t" && chmod 0444 "\$t" && mv -T "\$t" cluster-id.$' {
                $dir = $Matches[1]
                $id = $Matches[2]
                $val = $Matches[3]
                $ca = $Matches[4]
                if ($W.Dirs[$dir] -ne '0:0:755') { return [pscustomobject]@{ Out = ''; Err = "$dir is not a directory only root can write"; Exit = 4 } }
                if ($W.RecordLinks.ContainsKey($id) -or $W.LinkAtWrite) { return [pscustomobject]@{ Out = ''; Err = 'cluster-id is a symlink'; Exit = 3 } }
                $W.Records[$id] = $val
                if ($ca) { $W.RecordCa[$id] = $ca } else { $W.RecordCa.Remove($id) }
                return & $ok ''
            }
            '^sudo -n sh -c .cd /etc/overvisor/pve/\.records/([a-z][a-z0-9-]{1,30}) && if \[ -L cluster-id \] \|\| \[ ! -f cluster-id \]; then echo not-regular; else stat -c %u:%g:%a:%h cluster-id; cat cluster-id; fi.$' {
                $id = $Matches[1]
                if ($W.RecordLinks.ContainsKey($id) -or -not $W.Records.ContainsKey($id)) { return & $ok 'not-regular' }
                if ($W.ContainsKey('ReadBack')) { return & $ok $W.ReadBack }   # PESTER-01 review F3: a record that came out wrong
                return & $ok "0:0:444:1`n$($W.Records[$id])$(if ($W.RecordCa[$id]) { "`n$($W.RecordCa[$id])" })"
            }
            '^sudo -n rm -f /etc/overvisor/pve/(?:([a-z][a-z0-9-]{1,30})/)?cluster-id$' {
                $id = if ($Matches[1]) { $Matches[1] } else { 'acme-lab' }
                $W.LegacyRecords.Remove($id)
                $W.LegacyCa.Remove($id)
                return & $ok ''
            }
            # PESTER-01 F1: token and CA files are inspected and written by python3 through one O_NOFOLLOW fd (the programs
            # themselves run for real under /bin/sh in RecordCommands.Tests.ps1); here only their effect on the World.
            '(?s)^sudo -n timeout 30 python3 -I -c .import errno, hashlib, os, stat, sys\npath = sys\.argv\[1\]\n.*. (/etc/overvisor/pve/\S+)$' {
                $f = $W.Files[$Matches[1]]
                if (-not $f) { return & $ok 'missing' }
                if ($f.ContainsKey('Bad')) { return & $ok "!$($f.Bad)" }
                return & $ok "$($f.Mode) $(Get-Sha256Hex $f.Content)"
            }
            '(?s)^sudo -n timeout 30 python3 -I -c .import base64, errno, hashlib, os, stat, sys\nact, path = .*. (install|install-new|chown) (/etc/overvisor/pve/\S+) (\d+) (\d+) 0([0-7]+)$' {
                $act = $Matches[1]; $path = $Matches[2]; $mode = "$($Matches[3]):$($Matches[4]):$($Matches[5])"
                $f = $W.Files[$path]
                if ($act -ne 'chown' -and $W.FailOn -eq 'install token' -and $path -like '*/token') { return & $fail 'sudo: a password is required' }
                if ($act -eq 'install-new') {
                    if ($f) { return [pscustomobject]@{ Out = ''; Err = "$path exists, but it did not when it was inspected"; Exit = 3 } }
                    if (-not $W.Dirs.ContainsKey(($path -replace '/[^/]+$', ''))) { return & $fail 'FileNotFoundError' }
                    $f = @{ Content = (& $decode $InputText); Mode = $mode; Inplace = $false }
                    $W.Files[$path] = $f
                } else {
                    if (-not $f) { return [pscustomobject]@{ Out = ''; Err = "$path does not exist"; Exit = 3 } }
                    if ($f.ContainsKey('Bad')) { return [pscustomobject]@{ Out = ''; Err = "$path is a $($f.Bad)"; Exit = 3 } }
                    $f.Mode = $mode
                    if ($act -eq 'install') { $f.Content = & $decode $InputText; $f.Inplace = $true }
                }
                if ($W.ContainsKey('FileBack') -and $path -like $W.FileBack.Path) { return & $ok ($W.FileBack.Back -f (Get-Sha256Hex $f.Content)) }
                return & $ok "$($f.Mode):1 $(Get-Sha256Hex $f.Content)"
            }
            '^sudo -n chown 10098:10098 (/etc/overvisor/pve/[a-z0-9-]+) && sudo -n chmod 0750 \S+$' {   # Set-Dir only
                $W.Dirs[$Matches[1]] = '10098:10098:750'
                return & $ok ''
            }
        }
        throw "fake docker host: unexpected command: $cmd"
    }

    function Invoke-FakeOp([string[]]$a, $InputText) {
        $W = $script:World
        $W.SaSeen.Add([string]$env:OP_SERVICE_ACCOUNT_TOKEN)
        $ok = { param($out) [pscustomobject]@{ Out = [string]$out; Err = ''; Exit = 0 } }
        $cmd = $a -join ' '
        switch -regex ($cmd) {
            '^vault get Infra ' { return & $ok '{"id":"v1","name":"Infra"}' }
            '^item get (\S+) --vault Infra --fields label=credential --reveal$' {
                if ($W.OpItems.ContainsKey($Matches[1])) { return & $ok $W.OpItems[$Matches[1]] }
                return [pscustomobject]@{ Out = ''; Err = 'not found'; Exit = 1 }
            }
            '^item get (\S+) --vault Infra' {
                if ($W.OpItems.ContainsKey($Matches[1])) { return & $ok '{"id":"i1"}' }
                return [pscustomobject]@{ Out = ''; Err = "isn't an item"; Exit = 1 }
            }
            '^item create --vault Infra --format json -$' {
                if ($W.FailOn -eq 'op create') { return [pscustomobject]@{ Out = ''; Err = 'not signed in'; Exit = 1 } }
                $item = $InputText | ConvertFrom-Json
                $item.category | Should -Be 'API_CREDENTIAL'
                $W.OpItems[$item.title] = ($item.fields | Where-Object id -EQ 'credential').value
                $W.LastItem = $item
                return & $ok '{"id":"i2"}'
            }
            '^item delete (\S+) --vault Infra --archive$' { $W.OpItems.Remove($Matches[1]); return & $ok '' }
        }
        throw "fake op: unexpected command: $cmd"
    }

    function Invoke-Fake {
        param([string]$Exe, [string[]]$Arguments, [string]$InputText, [switch]$AllowFail, [string]$What, [bool]$HasInput)
        $script:World.Calls.Add([pscustomobject]@{ Exe = $Exe; Arguments = $Arguments; HasInput = $HasInput; InputText = $InputText })
        $r = switch ($Exe) {
            'ssh' {
                $target = $Arguments[4]
                if ($target -eq $script:PveTarget) { Invoke-FakePve (Split-ShWords $Arguments[5]) $InputText }
                elseif ($target -eq $script:DockerTarget) { Invoke-FakeDocker $Arguments[5] $InputText }
                else { throw "unexpected ssh target $target" }
            }
            'op' { Invoke-FakeOp $Arguments $InputText }
            default { throw "unexpected exe $Exe" }
        }
        if ($r.Exit -ne 0 -and -not $AllowFail) { throw "$What failed (exit $($r.Exit)): $($r.Err)" }
        $r
    }

    function Invoke-Run([switch]$DryRun, [switch]$Force, [string]$ClusterId = 'lab2', [string]$PveHost = 'root@10.0.0.31', [switch]$Standalone) {
        # Everything the script prints (Write-Host is stream 6, Write-Warning stream 3).
        $out = Invoke-Main -DryRun:$DryRun -Force:$Force -Standalone:$Standalone -ClusterId $ClusterId -PveHost $PveHost 6>&1 3>&1
        ($out | ForEach-Object { [string]$_ }) -join "`n"
    }

    # The clusters.json entry the script printed, parsed.
    function Get-Entry([string]$out) {
        $m = [regex]::Match($out, '(?ms)^\{\s*$.*?^\}\s*$')
        $m.Success | Should -BeTrue
        $m.Value | ConvertFrom-Json
    }

    $script:Mutating = '\b(add|modify|delete|remove|create|install|chown|chmod|tee|umask|rm|mv|mktemp)\b'
    function Get-MutatingCalls { @($script:World.Calls | Where-Object { ($_.Arguments -join ' ') -match $script:Mutating }) }
}

Describe 'New-OvervisorReadToken against a fake cluster' {
    BeforeEach {
        $script:World = New-World
        Mock Invoke-Native {
            Invoke-Fake -Exe $Exe -Arguments $Arguments -InputText $InputText -AllowFail:$AllowFail -What $What -HasInput $PesterBoundParameters.ContainsKey('InputText')
        }
        $env:OP_SERVICE_ACCOUNT_TOKEN = 'ops_fake_service_account'
    }
    AfterEach { Remove-Item Env:OP_SERVICE_ACCOUNT_TOKEN -ErrorAction SilentlyContinue }

    It 'creates the user, its ACL, the token, both copies of the secret and the CA file' {
        $out = Invoke-Run
        $W = $script:World
        $W.Users | Should -Contain 'overvisor@pve'
        foreach ($kind in 'user', 'token') {
            $got = @($W.Acls | Where-Object type -EQ $kind | ForEach-Object { "$($_.path) $($_.roleid) $($_.propagate)" })
            $got | Should -Be @('/ PVEAuditor 1')
        }
        $W.Tokens.console.privsep | Should -Be 1
        $W.Dirs['/etc/overvisor/pve/lab2'] | Should -BeExactly '10098:10098:750'
        $W.Files['/etc/overvisor/pve/lab2/token'].Content | Should -BeExactly $script:FakeSecret
        $W.Files['/etc/overvisor/pve/lab2/token'].Mode | Should -BeExactly '10098:10098:400'
        $W.Files['/etc/overvisor/pve/lab2/pve-root-ca.pem'].Content | Should -BeExactly $script:FakePem
        $W.Files['/etc/overvisor/pve/lab2/pve-root-ca.pem'].Mode | Should -BeExactly '0:0:444'
        @($W.OpItems.Keys) | Should -Be @('overvisor-pve-read-token-lab2')
        $W.OpItems['overvisor-pve-read-token-lab2'] | Should -BeExactly $script:FakeSecret
        ($W.LastItem.fields | Where-Object id -EQ 'username').value | Should -BeExactly 'overvisor@pve!console'
        ($W.LastItem.fields | Where-Object id -EQ 'hostname').value | Should -BeExactly 'https://10.0.0.31:8006'
        ($W.LastItem.fields | Where-Object id -EQ 'notesPlain').value | Should -Match 'pveum user token remove overvisor@pve console'
        $out | Should -Match 'cluster name: lab2'
        $out | Should -Match 'cluster-id: abcdef0123456789abcd'
        $out | Should -Match ([regex]::Escape("SHA-256 fingerprint: $($script:FakeFingerprint)"))
        $out | Should -Match 'PASS: 7 privileges, no write privilege'
        $W.SaSeen | Should -Not -Contain 'ops_fake_service_account'
        $env:OP_SERVICE_ACCOUNT_TOKEN | Should -BeExactly 'ops_fake_service_account'
    }

    It 'prints the clusters.json entry, with the node endpoints in node order, and the ops-token command' {
        $out = Invoke-Run
        $e = Get-Entry $out
        $e.id | Should -BeExactly 'lab2'
        $e.name | Should -BeExactly 'lab2'
        $e.site | Should -BeExactly '<fill in>'
        @($e.endpoints) | Should -Be @('https://10.0.0.31:8006', 'https://10.0.0.32:8006')
        $e.ca | Should -BeExactly '/run/secrets/pve/lab2/pve-root-ca.pem'
        $e.read_token_id | Should -BeExactly 'overvisor@pve!console'
        $e.read_token_file | Should -BeExactly '/run/secrets/pve/lab2/token'
        @($e.PSObject.Properties.Name) | Should -Be @('id', 'name', 'site', 'endpoints', 'ca', 'read_token_id', 'read_token_file')
        $out | Should -Match ([regex]::Escape('Set-OvervisorOpsToken.ps1 -ClusterId lab2 -PveHost root@10.0.0.31'))
    }

    It 'never puts the secret on a command line or in the output, and sends it only to its two destinations' {
        $out = Invoke-Run
        $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($script:FakeSecret))
        foreach ($c in $script:World.Calls) {
            ($c.Arguments -join ' ') | Should -Not -Match ([regex]::Escape($script:FakeSecret))
            ($c.Arguments -join ' ') | Should -Not -Match ([regex]::Escape($b64))
        }
        $out | Should -Not -Match ([regex]::Escape($script:FakeSecret))
        # stdin carries: the token file (base64), the 1Password item (JSON) and the CA (base64, no secret).
        $withInput = @($script:World.Calls | Where-Object { $_.HasInput })
        $withInput.Count | Should -Be 3
        $carrying = @($withInput | Where-Object { $_.InputText -match [regex]::Escape($script:FakeSecret) -or $_.InputText.Trim() -eq $b64 })
        $carrying.Count | Should -Be 2
        @($carrying | ForEach-Object { $_.Exe }) | Should -Be @('ssh', 'op')
    }

    It '-DryRun reads everything and changes nothing' {
        $out = Invoke-Run -DryRun
        Get-MutatingCalls | Should -BeNullOrEmpty
        $out | Should -Match 'would: create directory /etc/overvisor/pve/lab2'
        $out | Should -Match 'would: copy the CA to the docker host'
        $out | Should -Match 'would: create user overvisor@pve'
        $out | Should -Match 'would: mint token overvisor@pve!console'
        $out | Should -Match 'would: ACL / PVEAuditor propagate=1 for token'
        $out | Should -Match 'cluster-id: abcdef0123456789abcd'
        $script:World.Users | Should -Not -Contain 'overvisor@pve'
        $script:World.Dirs.Keys | Should -Not -Contain '/etc/overvisor/pve/lab2'
        $script:World.Files.Count | Should -Be 0
        $script:World.OpItems.Count | Should -Be 0
        (Get-Entry $out).read_token_file | Should -BeExactly '/run/secrets/pve/lab2/token'
    }

    It 'a second run changes nothing' {
        $null = Invoke-Run
        $script:World.Calls.Clear()
        $out = Invoke-Run
        Get-MutatingCalls | Should -BeNullOrEmpty
        $out | Should -Match 'Nothing to change'
        $out | Should -Match 'PASS'
    }

    It '-DryRun after a real run reports nothing to change and checks the live privileges' {
        $null = Invoke-Run
        $script:World.Calls.Clear()
        $out = Invoke-Run -DryRun
        Get-MutatingCalls | Should -BeNullOrEmpty
        $out | Should -Match 'Nothing to change'
        $out | Should -Match 'PASS'
    }

    It 'removes the token again when docker host refuses the token file, and says so' {
        $script:World.FailOn = 'install token'
        $err = $null
        try { $null = Invoke-Run } catch { $err = $_.Exception.Message }
        $err | Should -Match 'the token was removed again'
        $err | Should -Match 'password is required'
        $err | Should -Not -Match ([regex]::Escape($script:FakeSecret))
        $script:World.Tokens.Keys | Should -Not -Contain 'console'
        $script:World.OpItems.Count | Should -Be 0
        $script:World.Files.Keys | Should -Not -Contain '/etc/overvisor/pve/lab2/token'
    }

    It 'removes the token again when 1Password refuses the item' {
        $script:World.FailOn = 'op create'
        { Invoke-Run } | Should -Throw '*the token was removed again*'
        $script:World.Tokens.Keys | Should -Not -Contain 'console'
    }

    It 'says nothing was changed when minting fails' {
        $script:World.FailOn = 'token add'
        { Invoke-Run } | Should -Throw '*before anything was changed*'
    }

    # PESTER-01 F1: Set-ProtectedFile checks what the writer's own fd reads back (content, owner, mode, links); the fake's
    # writer is always right, so make it report a wrong file and the run must fail.
    It 'F1: a token whose read-back after the write is <Name> fails the run' -ForEach @(
        @{ Name = 'another content'; Back = '10098:10098:400:1 0000000000000000000000000000000000000000000000000000000000000000'; Msg = '*does not hold what was written (sha256 differs)*' }
        @{ Name = 'mode 0644'; Back = '10098:10098:644:1 {0}'; Msg = '*is 10098:10098:644:1 (uid:gid:mode:links), expected 10098:10098:400:1*' }
        @{ Name = 'owned by root'; Back = '0:0:400:1 {0}'; Msg = '*is 0:0:400:1 (uid:gid:mode:links), expected 10098:10098:400:1*' }
        @{ Name = 'two links'; Back = '10098:10098:400:2 {0}'; Msg = '*is 10098:10098:400:2 (uid:gid:mode:links), expected 10098:10098:400:1*' }
        @{ Name = 'no answer'; Back = ''; Msg = '*no read-back from writing *token*' }
    ) {
        $script:World.FileBack = @{ Path = '*/token'; Back = $Back }
        { Invoke-Run } | Should -Throw $Msg
    }

    It 'remints in place when the 1Password item is missing' {
        $null = Invoke-Run
        $script:World.OpItems.Clear()
        $script:World.Calls.Clear()
        $out = Invoke-Run
        $out | Should -Match 'remint token'
        $script:World.Files['/etc/overvisor/pve/lab2/token'].Inplace | Should -BeTrue
        $script:World.Files['/etc/overvisor/pve/lab2/token'].Mode | Should -BeExactly '10098:10098:400'
        $script:World.OpItems['overvisor-pve-read-token-lab2'] | Should -BeExactly $script:FakeSecret
        $out | Should -Match 'PASS'
    }

    It 'replaces a CA file that holds another certificate, and fixes a wrong mode' {
        $null = Invoke-Run
        $ca = '/etc/overvisor/pve/lab2/pve-root-ca.pem'
        $script:World.Files[$ca].Content = $script:OtherPem
        $out = Invoke-Run
        $out | Should -Match 'replace .*pve-root-ca.pem'
        $script:World.Files[$ca].Content | Should -BeExactly $script:FakePem
        $script:World.Files[$ca].Mode = '0:0:600'
        $out = Invoke-Run
        $out | Should -Match 'fix owner/mode of .*pve-root-ca.pem'
        $script:World.Files[$ca].Mode | Should -BeExactly '0:0:444'
        @($script:World.Calls | Where-Object { ($_.Arguments -join ' ') -match 'token (add|remove)' }).Count | Should -Be 1   # only the first mint
    }

    # PESTER-01 review F7: the owner/mode fix-ups of the CA and the token are changes, so -DryRun only announces them.
    # Without this case, a Set-ProtectedFile -OwnerAndModeOnly moved out of its Step (a chown/chmod on a dry run) went
    # unnoticed (the review's survivors "CA/token fix-up outside Step").
    It 'F7: -DryRun with the right CA and token but a wrong owner/mode announces both fix-ups and changes nothing; a real run fixes them' {
        $null = Invoke-Run
        $ca = '/etc/overvisor/pve/lab2/pve-root-ca.pem'; $tf = '/etc/overvisor/pve/lab2/token'
        $script:World.Files[$ca].Mode = '0:0:600'
        $script:World.Files[$tf].Mode = '0:0:400'
        $script:World.Calls.Clear()
        $out = Invoke-Run -DryRun
        Get-MutatingCalls | Should -BeNullOrEmpty
        $script:World.Files[$ca].Mode | Should -BeExactly '0:0:600' -Because '-DryRun must not chown/chmod the CA'
        $script:World.Files[$tf].Mode | Should -BeExactly '0:0:400' -Because '-DryRun must not chown/chmod the token'
        $out | Should -Match 'would: fix owner/mode of /etc/overvisor/pve/lab2/pve-root-ca\.pem \(is 0:0:600\)'
        $out | Should -Match 'would: fix owner/mode of /etc/overvisor/pve/lab2/token \(is 0:0:400\)'
        $script:World.Calls.Clear()
        $out = Invoke-Run
        $out | Should -Match 'doing: fix owner/mode of /etc/overvisor/pve/lab2/pve-root-ca\.pem'
        $out | Should -Match 'doing: fix owner/mode of /etc/overvisor/pve/lab2/token'
        $script:World.Files[$ca].Mode | Should -BeExactly '0:0:444'
        $script:World.Files[$tf].Mode | Should -BeExactly '10098:10098:400'
        @($script:World.Calls | Where-Object { ($_.Arguments -join ' ') -match 'token (add|remove)' }) | Should -BeNullOrEmpty
    }

    It 'fails the check when the token holds a write privilege' {
        $null = Invoke-Run
        $script:World.ExtraPriv = 'VM.PowerMgmt'
        $err = $null
        try { $null = Invoke-Run } catch { $err = $_.Exception.Message }
        $err | Should -Match 'not read-only'
    }

    It 'warns, but passes, when PVEAuditor lacks Mapping.Audit' {
        $script:World.Roles.PVEAuditor = 'Datastore.Audit,Pool.Audit,SDN.Audit,Sys.Audit,VM.Audit,VM.GuestAgent.Audit'
        $out = Invoke-Run
        $out | Should -Match 'lacks Mapping.Audit'
        $out | Should -Match 'PASS: 6 privileges'
    }

    It 'refuses acme-lab without -Force, before calling any host' {
        { Invoke-Run -ClusterId 'acme-lab' -PveHost 'root@10.0.0.31' } | Should -Throw '*already exists*'
        $script:World.Calls.Count | Should -Be 0
    }

    It 'with -Force, acme-lab goes under /etc/overvisor/pve/acme-lab and leaves the live token file alone' {
        # A node of acme-lab (the script refuses -ClusterId acme-lab on any other cluster: review H3).
        $script:World.ClusterStatus[0].name = 'acme-lab'
        $script:World.ClusterStatus[0].'cluster-id' = 'acmelab0clusterid001'
        $out = Invoke-Run -Force -ClusterId 'acme-lab'
        $out | Should -Match 'acme-lab with -Force'
        $script:World.Files.Keys | Should -Contain '/etc/overvisor/pve/acme-lab/token'
        $script:World.Files.Keys | Should -Not -Contain '/etc/overvisor/pve/token'
        @($script:World.OpItems.Keys) | Should -Be @('overvisor-pve-read-token-acme-lab')
    }

    It 'refuses a missing or malformed -ClusterId or -PveHost, before calling any host (<Name>)' -ForEach @(
        @{ Name = 'no cluster id'; Cid = ''; Pve = 'root@10.0.0.31'; Err = '*-ClusterId is required*' }
        @{ Name = 'upper case'; Cid = 'Lab2'; Pve = 'root@10.0.0.31'; Err = '*not a slug*' }
        @{ Name = 'leading digit'; Cid = '2lab'; Pve = 'root@10.0.0.31'; Err = '*not a slug*' }
        @{ Name = 'path'; Cid = 'lab2/../x'; Pve = 'root@10.0.0.31'; Err = '*not a slug*' }
        @{ Name = 'too long'; Cid = ('x' * 32); Pve = 'root@10.0.0.31'; Err = '*not a slug*' }
        @{ Name = 'no pve host'; Cid = 'lab2'; Pve = ''; Err = '*-PveHost is required*' }
        @{ Name = 'ssh option'; Cid = 'lab2'; Pve = '-oProxyCommand=x'; Err = '*not user@host*' }
    ) {
        { Invoke-Run -ClusterId $Cid -PveHost $Pve } | Should -Throw $Err
        $script:World.Calls.Count | Should -Be 0
    }

    It 'names a standalone node by its node name and warns that there is no cluster-id (with -Standalone: re-review R6)' {
        $script:World.ClusterStatus = @(@{ type = 'node'; id = 'node/solo'; name = 'solo'; nodeid = 0; ip = '10.0.0.31'; online = 1; local = 1 })
        $out = Invoke-Run -Standalone
        $out | Should -Match 'standalone node'
        $out | Should -Match 'No cluster-id'
        (Get-Entry $out).name | Should -BeExactly 'solo'
    }

    It 'has no built-in host, vault or cluster, and refuses to run without -DockerHost before calling any host' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot/New-OvervisorReadToken.ps1", [ref]$null, [ref]$null)
        foreach ($p in $ast.ParamBlock.Parameters) { $p.DefaultValue | Should -BeNullOrEmpty -Because "-$($p.Name.VariablePath.UserPath) must have no default value of one site" }
        foreach ($k in 'DockerHost', 'Vault', 'DefaultCluster', 'DefaultClusterUuid', 'DefaultPveHost') { $script:SiteDefaults[$k] | Should -BeExactly '' }
        try {
            Set-Site @{}
            { Invoke-Run } | Should -Throw '*-DockerHost is required*'
        } finally { Set-Site $script:TestSite }
        $script:World.Calls.Count | Should -Be 0
    }

    It 'validates -ClusterId on the script''s own parameter (case-sensitive)' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot/New-OvervisorReadToken.ps1", [ref]$null, [ref]$null)
        $cid = $ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'ClusterId' }
        $re = ($cid.Attributes | Where-Object { $_.TypeName.Name -eq 'ValidatePattern' }).PositionalArguments[0].Value
        'lab2' | Should -Match $re
        'Lab2' | Should -Not -Match $re
    }
}

# CLU-01 review, finding H3: a token must never be written for another cluster than the one named.
Describe 'CLU-01 review' {
    BeforeEach {
        $script:World = New-World
        Mock Invoke-Native {
            Invoke-Fake -Exe $Exe -Arguments $Arguments -InputText $InputText -AllowFail:$AllowFail -What $What -HasInput $PesterBoundParameters.ContainsKey('InputText')
        }
        $env:OP_SERVICE_ACCOUNT_TOKEN = 'ops_fake_service_account'
    }
    AfterEach { Remove-Item Env:OP_SERVICE_ACCOUNT_TOKEN -ErrorAction SilentlyContinue }

    It 'FINDING H3: a -PveHost that is acme-lab''s node, with -ClusterId lab2, must not remint acme-lab''s read token' {
        # -PveHost typo: the host answers with acme-lab's cluster-id, where overvisor@pve!console already exists with
        # privsep 0 (the running API's read token) and the user has ACLs. Today the script prints the cluster-id and
        # goes on: "the token exists without privilege separation" → remove + add (acme-lab's API loses every read),
        # and Set-Acls removes the user's ACL lines that are not PVEAuditor on /.
        $W = $script:World
        $W.ClusterStatus[0].name = 'acme-lab'
        $W.ClusterStatus[0].'cluster-id' = 'acmelab0clusterid001'
        $W.Users += 'overvisor@pve'
        $W.Tokens['console'] = @{ privsep = 0 }
        { Invoke-Run -ClusterId 'lab2' } | Should -Throw
        @($W.Calls | Where-Object { ($_.Arguments -join ' ') -match 'token remove|token add|acl delete' }) | Should -BeNullOrEmpty
    }

    # Review fixes (H3)
    It 'H3: the refusal names acme-lab and nothing on the docker host or in 1Password is touched' {
        $script:World.ClusterStatus[0].'cluster-id' = 'acmelab0clusterid001'
        { Invoke-Run -ClusterId 'lab2' } | Should -Throw '*is a node of acme-lab*'
        $script:World.Files.Count | Should -Be 0
        $script:World.OpItems.Count | Should -Be 0
    }

    It 'H3: -ClusterId acme-lab -Force on a host of another cluster is refused' {
        { Invoke-Run -Force -ClusterId 'acme-lab' } | Should -Throw '*is not a node of acme-lab*'
        @($script:World.Calls | Where-Object { ($_.Arguments -join ' ') -match 'token remove|token add|acl delete' }) | Should -BeNullOrEmpty
    }

    It 'H3: a cluster name that differs from -ClusterId is a warning, not a refusal' {
        $script:World.ClusterStatus[0].name = 'lab-two'
        $out = Invoke-Run
        $out | Should -Match "named 'lab-two' but -ClusterId is 'lab2'"
    }

    # A regression test: the FINDING it names is fixed.
    It 'FINDING R2: -ClusterId lab3 with a node of lab2 must not remint lab2''s read token' {
        # -PveHost is lab2's node (the default World), where overvisor@pve!console exists with privsep 0. Only
        # acme-lab's cluster-id is refused; 'lab2' vs 'lab3' is a warning, so the token is removed and added again
        # (lab2's API loses every read) and lab2's new secret is written as lab3's.
        $W = $script:World
        $W.Users += 'overvisor@pve'
        $W.Tokens['console'] = @{ privsep = 0 }
        # Fix (re-review fixes): lab2 was set up by these scripts, so the docker host records its cluster-id. (A cluster set up
        # before cluster-ids were recorded is not known; only acme-lab's is built in.)
        $W.Records['lab2'] = 'abcdef0123456789abcd'
        { Invoke-Run -ClusterId 'lab3' } | Should -Throw
        @($W.Calls | Where-Object { ($_.Arguments -join ' ') -match 'token remove|token add|acl delete' }) | Should -BeNullOrEmpty
    }

    # Re-review fixes (R2, R6): the cluster-ids recorded on the docker host.
    It 'R2: refuses, on -DryRun too, a host whose cluster-id is recorded for another -ClusterId' {
        $null = Invoke-Run
        $script:World.Calls.Clear()
        { Invoke-Run -DryRun -ClusterId 'lab3' } | Should -Throw '*is a node of lab2*'
        Get-MutatingCalls | Should -BeNullOrEmpty
        $script:World.Dirs.Keys | Should -Not -Contain '/etc/overvisor/pve/lab3'
    }

    It 'R2: refuses a -ClusterId whose recorded cluster-id differs from the host''s' {
        $script:World.Records['lab2'] = 'zzzzzzzzzzzzzzzzzzzz'
        { Invoke-Run } | Should -Throw '*is not a node of lab2*'
        Get-MutatingCalls | Should -BeNullOrEmpty
        $script:World.Files.Count | Should -Be 0
    }

    It 'R2: records the cluster-id when a run first succeeds, not in a dry run; a second run changes nothing' {
        $out = Invoke-Run -DryRun
        $out | Should -Match 'would: record cluster-id abcdef0123456789abcd for lab2'
        $script:World.Records.Count | Should -Be 0
        $out = Invoke-Run
        $script:World.Records['lab2'] | Should -BeExactly 'abcdef0123456789abcd'
        $script:World.Calls.Clear()
        $out = Invoke-Run
        Get-MutatingCalls | Should -BeNullOrEmpty
        $out | Should -Match 'ok: /etc/overvisor/pve/\.records/lab2/cluster-id records abcdef0123456789abcd'   # W1 moved the record
    }

    It 'R2: acme-lab with -Force records its cluster-id next to its files from before CLU-01' {
        $script:World.ClusterStatus[0].name = 'acme-lab'
        $script:World.ClusterStatus[0].'cluster-id' = 'acmelab0clusterid001'
        $null = Invoke-Run -Force -ClusterId 'acme-lab'
        $script:World.Records['acme-lab'] | Should -BeExactly 'acmelab0clusterid001'
        $writes = @($script:World.Calls | Where-Object { ($_.Arguments -join ' ') -match 'mktemp' } | ForEach-Object { $_.Arguments[5] })
        $writes.Count | Should -Be 1
        $writes[0] | Should -Match '^sudo -n sh -c .cd /etc/overvisor/pve/\.records/acme-lab && if \[ -L cluster-id \]; .* && mv -T "\$t" cluster-id.$'  # W1
    }

    It 'R6: a standalone node is refused without -Standalone, on -DryRun too, before any change' {
        $script:World.ClusterStatus = @(@{ type = 'node'; id = 'node/solo'; name = 'solo'; nodeid = 0; ip = '10.0.0.31'; online = 1; local = 1 })
        { Invoke-Run -DryRun -ClusterId 'edge' } | Should -Throw '*-Standalone*'
        Get-MutatingCalls | Should -BeNullOrEmpty
    }

    It 'R6: a cluster row without a cluster-id is refused, also with -Standalone' {
        $script:World.ClusterStatus[0].'cluster-id' = $null
        { Invoke-Run } | Should -Throw '*without a cluster-id*'
        { Invoke-Run -Standalone } | Should -Throw '*without a cluster-id*'
        Get-MutatingCalls | Should -BeNullOrEmpty
    }

    It 'R6: with -Standalone, a new -ClusterId records standalone:`<node`>; the same node under another id is refused' {
        $script:World.ClusterStatus = @(@{ type = 'node'; id = 'node/solo'; name = 'solo'; nodeid = 0; ip = '10.0.0.31'; online = 1; local = 1 })
        $null = Invoke-Run -Standalone -ClusterId 'edge'
        $script:World.Records['edge'] | Should -BeExactly 'standalone:solo'
        $script:World.Calls.Clear()
        $out = Invoke-Run -Standalone -ClusterId 'edge'
        Get-MutatingCalls | Should -BeNullOrEmpty
        $out | Should -Match 'Nothing to change'
        { Invoke-Run -Standalone -ClusterId 'edge2' } | Should -Throw '*is a node of edge*'
    }

    It 'refuses the reserved ids (acme-lab''s file names), before calling any host (<_>)' -ForEach @('cluster-id', 'token', 'ops-token') {
        { Invoke-Run -ClusterId $_ } | Should -Throw '*reserved*'
        $script:World.Calls.Count | Should -Be 0
    }

    # ---- verification fixes V2, V4 ---------------------------------------------------------------------------------

    It 'V2: a standalone node is recorded with its CA fingerprint, and another CA under the same node name is refused' {
        $script:World.ClusterStatus = @(@{ type = 'node'; id = 'node/pve'; name = 'pve'; nodeid = 0; ip = '10.0.0.31'; online = 1; local = 1 })
        $null = Invoke-Run -Standalone -ClusterId 'edge'
        $script:World.Records['edge'] | Should -BeExactly 'standalone:pve'
        $script:World.RecordCa['edge'] | Should -BeExactly ('ca-sha256:' + ($script:FakeFingerprint -replace ':', '').ToLowerInvariant())
        $script:World.CaPem = $script:OtherPem   # another install, also called pve
        $script:World.Calls.Clear()
        { Invoke-Run -Standalone -ClusterId 'edge' } | Should -Throw '*is not a node of edge*'
        Get-MutatingCalls | Should -BeNullOrEmpty
    }

    It 'V2: a record in the old standalone:`<node`> form is refused with an explanation, on -DryRun too' {
        $script:World.ClusterStatus = @(@{ type = 'node'; id = 'node/pve'; name = 'pve'; nodeid = 0; ip = '10.0.0.31'; online = 1; local = 1 })
        $script:World.Records['edge'] = 'standalone:pve'
        { Invoke-Run -DryRun -Standalone -ClusterId 'edge' } | Should -Throw '*old form*'
        { Invoke-Run -DryRun -Standalone -ClusterId 'edge2' } | Should -Throw '*old form*'
        Get-MutatingCalls | Should -BeNullOrEmpty
    }

    It 'V4: a cluster-id record that is a symlink refuses before any change, -DryRun too' {
        $script:World.RecordLinks['lab2'] = $true
        # W1 replaced the V4 message "is a symlink" with one refusal for every kind, naming the kind.
        { Invoke-Run -DryRun } | Should -Throw '*/etc/overvisor/pve/.records/lab2/cluster-id is not a regular root-owned 0444 cluster-id record (symlink)*'
        { Invoke-Run } | Should -Throw '*/etc/overvisor/pve/.records/lab2/cluster-id is not a regular root-owned 0444 cluster-id record (symlink)*'
        Get-MutatingCalls | Should -BeNullOrEmpty
    }
    # ---- verification fix W1 ---------------------------------------------------------------------------------------

    It 'W1: the record goes into .records/`<cid`>; an old-place record is moved; a bad one refuses, -DryRun too' {
        $null = Invoke-Run
        $script:World.Records['lab2'] | Should -BeExactly 'abcdef0123456789abcd'
        $script:World.Dirs['/etc/overvisor/pve/.records/lab2'] | Should -BeExactly '0:0:755'
        $script:World = New-World
        $script:World.LegacyRecords['acme-lab'] = 'acmelab0clusterid001'
        $null = Invoke-Run
        $script:World.LegacyRecords.Count | Should -Be 0
        $script:World.Records['acme-lab'] | Should -BeExactly 'acmelab0clusterid001'
        $script:World = New-World
        $script:World.LegacyRecords['lab2'] = @{ Bad = 'symlink' }
        { Invoke-Run -DryRun } | Should -Throw '*/etc/overvisor/pve/lab2/cluster-id is not a regular root-owned 0444 cluster-id record (symlink)*'
        Get-MutatingCalls | Should -BeNullOrEmpty
    }

    # PESTER-01: every kind the remote read reports is refused by name. Before the fix, 'not-root-0444' (the kind with
    # digits) fell through to the generic "cannot be read" refusal: still refused, but the operator was not told why.
    It 'W1: a record that is not a regular root-owned 0444 file refuses every run, -DryRun too, naming only its path and kind (<_>)' -ForEach @('symlink', 'not-regular', 'not-root-0444', 'changed-while-read', 'too-large', 'unreadable') {
        $script:World.LegacyRecords['lab2'] = @{ Bad = $_ }
        { Invoke-Run -DryRun } | Should -Throw "docker host: /etc/overvisor/pve/lab2/cluster-id is not a regular root-owned 0444 cluster-id record ($_). Nothing was changed.*"
        $script:World.LegacyRecords.Clear()
        $script:World.RecordBad['lab2'] = $_
        { Invoke-Run } | Should -Throw "docker host: /etc/overvisor/pve/.records/lab2/cluster-id is not a regular root-owned 0444 cluster-id record ($_). Nothing was changed.*"
        Get-MutatingCalls | Should -BeNullOrEmpty
    }


    # PESTER-01 review F3 (mutant rec-readback): the read-back after the record write is what tells a record that came out
    # wrong (owner, mode, links, content) from a good one; the fake's write is always right, so make its read-back wrong.
    It 'F3: a record whose read-back after the write is <Name> fails the run' -ForEach @(
        @{ Name = 'mode 0644'; Back = "0:0:644:1`nabcdef0123456789abcd" }
        @{ Name = 'owned by 10098'; Back = "10098:10098:444:1`nabcdef0123456789abcd" }
        @{ Name = 'two links'; Back = "0:0:444:2`nabcdef0123456789abcd" }
        @{ Name = 'another cluster-id'; Back = "0:0:444:1`nffffffffffffffffffff" }
        @{ Name = 'not regular'; Back = 'not-regular' }
    ) {
        $script:World.ReadBack = $Back
        { Invoke-Run } | Should -Throw '*/etc/overvisor/pve/.records/lab2/cluster-id does not hold the record (0:0 0444, one link) after writing it*'
    }

    # PESTER-01 review F3 (mutant legacy-move-nostep): only the ops script's tests ran -DryRun with an old-place record.
    It 'F3/W1: records in the old places are read, but -DryRun moves none; a passing run moves them into .records' {
        $script:World.LegacyRecords['acme-lab'] = 'acmelab0clusterid001'
        $script:World.LegacyRecords['lab2'] = 'abcdef0123456789abcd'
        { Invoke-Run -DryRun -ClusterId 'lab3' } | Should -Throw '*is a node of lab2*'   # the old record still protects lab2
        $out = Invoke-Run -DryRun
        $out | Should -Match 'move .*/etc/overvisor/pve/lab2/cluster-id'
        Get-MutatingCalls | Should -BeNullOrEmpty
        $script:World.LegacyRecords.Count | Should -Be 2
        $script:World.Records.Count | Should -Be 0
        $null = Invoke-Run
        $script:World.LegacyRecords.Count | Should -Be 0
        $script:World.Records['acme-lab'] | Should -BeExactly 'acmelab0clusterid001'
        $script:World.Records['lab2'] | Should -BeExactly 'abcdef0123456789abcd'
    }

    It 'V4: a symlink planted between the read and the write fails the run and records nothing' {
        $script:World.LinkAtWrite = $true
        { Invoke-Run } | Should -Throw '*cluster-id is a symlink*'
        $script:World.Records.ContainsKey('lab2') | Should -BeFalse
    }

    # ---- CLU-01 X1, X2 (PESTER-01) ----------------------------------------------------------------------------------

    It 'X1: every record is opened once with O_NOFOLLOW|O_NONBLOCK|O_NOCTTY and checked through fstat before a byte is read' {
        $py = $script:RecordReadPy
        $script:RecordReadCommand | Should -BeExactly "sudo -n timeout 30 python3 -I -c '$py'"
        $py | Should -Not -Match "'"                      # sent inside '...'
        $py | Should -Not -Match "`r"
        $py | Should -Match ([regex]::Escape('os.open(f, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)'))
        $py | Should -Match ([regex]::Escape('st = os.fstat(fd)'))
        $py | Should -Match ([regex]::Escape('(st.st_dev, st.st_ino) != (before.st_dev, before.st_ino)'))
        # the read (os.read) comes after every check, and nothing else opens the path
        $py.IndexOf('os.read(fd, 201)') | Should -BeGreaterThan $py.IndexOf('return b"!too-large"')
        ([regex]::Matches($py, 'open\(')).Count | Should -Be 1
        $py | Should -Not -Match 'exec 3<'
        # both scripts send the same read, byte for byte
        $other = if ($PSCommandPath -match 'ReadToken') { 'Set-OvervisorOpsToken.ps1' } else { 'New-OvervisorReadToken.ps1' }
        $text = Get-Content -Raw "$PSScriptRoot/$other"
        $text.Replace("`r`n", "`n") | Should -Match ([regex]::Escape("`$script:RecordReadPy = @'`n$py`n'@"))
    }

    It 'X2: refuses, on -DryRun too and before reading any record, <D> that is <State>' -ForEach @(
        @{ D = '/etc/overvisor/pve'; State = '10098:750' }
        @{ D = '/etc/overvisor/pve'; State = '0:775' }
        @{ D = '/etc/overvisor/pve'; State = '0:757' }
        @{ D = '/etc/overvisor/pve'; State = 'symlink' }
        @{ D = '/etc/overvisor/pve'; State = 'missing' }
        @{ D = '/etc/overvisor'; State = '0:777' }
        @{ D = '/etc/overvisor'; State = '1000:755' }
        @{ D = '/etc/overvisor/pve/.records'; State = '10098:755' }
        @{ D = '/etc/overvisor/pve/.records'; State = '0:770' }
        @{ D = '/etc/overvisor/pve/.records'; State = 'symlink' }
        @{ D = '/etc/overvisor/pve/.records'; State = 'not-a-directory' }
    ) {
        $script:World.DirStates[$D] = $State
        foreach ($dry in $true, $false) {
            $script:World.Calls.Clear()
            { Invoke-Run -DryRun:$dry -ClusterId 'lab2' -PveHost 'root@10.0.0.31' } | Should -Throw "docker host: $D is *, but it must be a directory owned by root that only root can write*Nothing was changed*"
            Get-MutatingCalls | Should -BeNullOrEmpty
            @($script:World.Calls | Where-Object { ($_.Arguments -join ' ') -match 'cluster-id|pveum' }) | Should -BeNullOrEmpty
        }
    }

    It 'X2: passes for root-owned directories only root can write, and a .records that does not exist yet (<Pve>, <Records>)' -ForEach @(
        @{ Pve = '0:755'; Records = 'missing' }
        @{ Pve = '0:700'; Records = '0:755' }
        @{ Pve = '0:1755'; Records = '0:711' }
    ) {
        $script:World.DirStates['/etc/overvisor/pve'] = $Pve
        $script:World.DirStates['/etc/overvisor/pve/.records'] = $Records
        $out = Invoke-Run -DryRun -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        $out | Should -Match '/etc/overvisor and /etc/overvisor/pve are directories only root can write'
    }
}

Describe 'No test reaches a real host' {
    It 'ssh, scp and op are guards that throw, so an Invoke-Native that is not mocked reaches no host' {
        foreach ($c in 'ssh', 'scp', 'op') { (Get-Command $c).CommandType | Should -Be 'Function' }
        { Invoke-Native -Exe 'ssh' -Arguments @('-o', 'BatchMode=yes', 'admin@10.20.0.68', 'true') } | Should -Throw '*PESTER-01 guard: a test reached ssh*'
        { Invoke-Native -Exe 'op' -Arguments @('vault', 'list') } | Should -Throw '*PESTER-01 guard: a test reached op*'
    }
}

# GEN-01: this site's settings, -SecretStore and -BaseDir. The same tests for both token scripts.
Describe 'GEN-01: site settings and secret store (New-OvervisorReadToken)' {
    BeforeEach {
        $script:World = New-World
        Mock Invoke-Native {
            Invoke-Fake -Exe $Exe -Arguments $Arguments -InputText $InputText -AllowFail:$AllowFail -What $What -HasInput $PesterBoundParameters.ContainsKey('InputText')
        }
    }
    AfterEach { Set-Site $script:TestSite; $env:OVERVISOR_TOKEN_CONFIG = $null }

    It 'File store: the secret goes only to the file on the docker host, op is never called, a second run changes nothing' {
        Set-Site @{ DockerHost = 'admin@10.20.0.68' }
        $out = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        @($script:World.Calls | Where-Object Exe -EQ 'op').Count | Should -Be 0
        $script:World.OpItems.Count | Should -Be 0
        $f = $script:World.Files['/etc/overvisor/pve/lab2/token']
        $f.Content | Should -BeExactly $script:FakeSecret
        $f.Mode | Should -BeExactly '10098:10098:400'
        $out | Should -Not -Match ([regex]::Escape($script:FakeSecret))
        $out | Should -Not -Match '1Password'
        foreach ($c in $script:World.Calls) { ($c.Arguments -join ' ') | Should -Not -Match ([regex]::Escape($script:FakeSecret)) }
        $script:World.Calls.Clear()
        $out = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        Get-MutatingCalls | Should -BeNullOrEmpty
        $out | Should -Match 'Nothing to change'
    }

    It 'OnePassword: an item whose secret op cannot show refuses the run and leaves the live token alone' {
        $null = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        foreach ($t in @($script:World.OpItems.Keys)) { $script:World.OpItems[$t] = "[use 'op item get x --reveal' to reveal]" }
        $script:World.Calls.Clear()
        { Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31' } | Should -Throw '*op does not show a token secret*'
        Get-MutatingCalls | Should -BeNullOrEmpty
        $script:World.Tokens.Count | Should -Be 1
    }

    It 'File store: a token whose file is gone is reminted (its secret cannot be read back)' {
        Set-Site @{ DockerHost = 'admin@10.20.0.68' }
        $null = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        $script:World.Files.Remove('/etc/overvisor/pve/lab2/token')
        $out = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        $out | Should -Match 'doing: remint token .* is missing on the docker host'
        ($script:World.Files['/etc/overvisor/pve/lab2/token']).Content | Should -BeExactly $script:FakeSecret
    }

    It 'File store: a failed write removes the token again' {
        Set-Site @{ DockerHost = 'admin@10.20.0.68' }
        $script:World.FailOn = 'install token'
        { Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31' } | Should -Throw '*the token was removed again*'
        $script:World.Tokens.Count | Should -Be 0
    }

    It 'a cluster with a record but no directory of its own is refused before the token is touched (it is on the single-file mounts)' {
        $script:World.Records['lab2'] = 'abcdef0123456789abcd'
        { Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31' } | Should -Throw '*run again with -DefaultCluster lab2*'
        @($script:World.Calls | Where-Object { ($_.Arguments -join ' ') -match 'user token (add|remove)' }).Count | Should -Be 0
    }

    It 'a top-level record without -DefaultCluster is refused' {
        Set-Site @{ DockerHost = 'admin@10.20.0.68' }
        $script:World.LegacyRecords['acme-lab'] = 'acmelab0clusterid001'
        { Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31' } | Should -Throw '*no -DefaultCluster is set*'
        Get-MutatingCalls | Should -BeNullOrEmpty
    }

    It '-BaseDir: every remote command, path and advice uses it, none the default' {
        Set-Site @{ DockerHost = 'admin@10.20.0.68'; BaseDir = '/srv/pm' }
        $script:Seen = [System.Collections.Generic.List[string]]::new()
        Mock Invoke-Native {
            $script:Seen.Add(($Arguments -join ' '))
            $a = @($Arguments | ForEach-Object { $_.Replace('/srv/pm', '/etc/overvisor') })
            $r = Invoke-Fake -Exe $Exe -Arguments $a -InputText $InputText -AllowFail:$AllowFail -What $What -HasInput $PesterBoundParameters.ContainsKey('InputText')
            [pscustomobject]@{ Out = $r.Out.Replace('/etc/overvisor', '/srv/pm'); Err = $r.Err; Exit = $r.Exit }
        }
        $out = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        ($script:Seen -join "`n") | Should -Match '/srv/pm/pve/lab2/'
        ($script:Seen -join "`n") | Should -Not -Match '/etc/overvisor'
        $out | Should -Match '/srv/pm/clusters\.json'
        $out | Should -Not -Match '/etc/overvisor'
        $script:World.Records['lab2'] | Should -BeExactly 'abcdef0123456789abcd'
    }

    It 'refuses a bad setting: <Name>' -ForEach @(
        @{ Name = 'a BaseDir with a quote'; S = @{ BaseDir = "/etc/x'; id" }; Like = '*not a plain absolute path*' }
        @{ Name = 'a BaseDir with ..'; S = @{ BaseDir = '/etc/../root' }; Like = '*not a plain absolute path*' }
        @{ Name = 'a relative AppDir'; S = @{ AppDir = 'opt' }; Like = '*not a plain absolute path*' }
        @{ Name = 'an ssh option as DockerHost'; S = @{ DockerHost = '-oProxyCommand=x' }; Like = '*not user@host*' }
        @{ Name = 'OnePassword without a vault'; S = @{ SecretStore = 'OnePassword' }; Like = '*needs -Vault*' }
        @{ Name = 'an unknown store'; S = @{ SecretStore = 'Paper' }; Like = '*not File or OnePassword*' }
        @{ Name = 'a cluster-id without its cluster'; S = @{ DefaultClusterUuid = 'abc' }; Like = '*need -DefaultCluster*' }
        @{ Name = 'a reserved default cluster'; S = @{ DefaultCluster = 'token' }; Like = '*reserved*' }
    ) {
        { Set-Site $S } | Should -Throw $Like
    }

    It 'settings file: read from -ConfigFile or OVERVISOR_TOKEN_CONFIG; the command line wins; unknown keys and non-strings are refused' {
        $f = Join-Path $TestDrive 'site.json'
        '{"DockerHost": "admin@10.20.0.68", "Vault": "Infra", "SecretStore": "OnePassword"}' | Set-Content $f
        $s = Get-SiteSettings @{ Vault = 'Other' } $f
        $s.DockerHost | Should -BeExactly 'admin@10.20.0.68'
        $s.Vault | Should -BeExactly 'Other'
        $s.BaseDir | Should -BeExactly '/etc/overvisor'
        $env:OVERVISOR_TOKEN_CONFIG = $f
        (Get-SiteSettings @{} '').SecretStore | Should -BeExactly 'OnePassword'
        '{"DockerHots": "x"}' | Set-Content $f
        { Get-SiteSettings @{} $f } | Should -Throw "*unknown setting 'DockerHots'*"
        '{"Vault": 1}' | Set-Content $f
        { Get-SiteSettings @{} $f } | Should -Throw "*'Vault' must be a string*"
        { Get-SiteSettings @{} (Join-Path $TestDrive 'none.json') } | Should -Throw '*does not exist*'
    }
}
