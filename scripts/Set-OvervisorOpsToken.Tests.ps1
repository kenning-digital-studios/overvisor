#Requires -Version 7.2
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
# SPDX-License-Identifier: AGPL-3.0-or-later

# Pester tests for Set-OvervisorOpsToken.ps1, with mocks only: Invoke-Native is replaced by a fake node1 (pveum,
# pvesh), docker host (sudo, base64, install) and op that keep state, so a run, a second run, a dry run and failures can be
# checked end to end. Nothing here talks to a real host.
#   Invoke-Pester ./scripts/Set-OvervisorOpsToken.Tests.ps1 -Output Detailed

BeforeAll {
    . $PSScriptRoot/Set-OvervisorOpsToken.ps1
    $script:TestSite = @{ DockerHost = 'admin@10.20.0.68'; SecretStore = 'OnePassword'; Vault = 'Infra'; DefaultCluster = 'acme-lab'; DefaultClusterUuid = 'acmelab0clusterid001'; DefaultPveHost = 'root@10.20.0.21' }
    Set-Site $script:TestSite

    # PESTER-01: no test can reach a real host. Functions win over native commands in PowerShell, so even an
    # Invoke-Native that is not mocked runs these, never /usr/bin/ssh or op (test 'No test reaches a real host').
    function ssh { throw "PESTER-01 guard: a test reached ssh $($args -join ' ')" }
    function scp { throw 'PESTER-01 guard: a test reached scp' }
    function op { throw "PESTER-01 guard: a test reached op $($args -join ' ')" }

    $script:FakeSecret = '00000000-fa4e-4000-8000-000000000000'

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
            Storage   = @(
                @{ storage = 'backup-a'; type = 'pbs'; content = 'backup' }
                @{ storage = 'local'; type = 'dir'; content = 'import,iso,backup,vztmpl' }
                @{ storage = 'san-iscsi'; type = 'iscsi'; content = 'none' }
                @{ storage = 'local-lvm'; type = 'lvmthin'; content = 'rootdir,images' }
                @{ storage = 'san-vm'; type = 'lvm'; content = 'rootdir,images' }
            )
            Roles     = @{ PVEAdmin = 'Sys.Audit,VM.Allocate' }
            Users     = @('root@pam', 'overvisor@pve')
            Acls      = [System.Collections.Generic.List[object]]::new()
            Tokens    = @{}
            File      = $null      # @{ Path; Content; Mode }
            Dirs      = @{ '/etc/overvisor' = '0:0:755'; '/etc/overvisor/pve' = '0:0:755' }   # docker host directories: path -> uid:gid:mode
            DirStates = @{}   # X2: path -> what the trust check prints instead (e.g. 'symlink', '10098:755')
            PveTargets = [System.Collections.Generic.List[string]]::new()
            OpItems   = @{}        # title -> credential
            Calls     = [System.Collections.Generic.List[object]]::new()
            FailOn    = $null
            ExtraPriv = $null
            AccessPerm = $null   # $null: no /access paths; @{}: listed but empty; @{ priv = 1 }: holds a privilege
            SaSeen    = [System.Collections.Generic.List[string]]::new()
            # /cluster/status per ssh target: which Proxmox cluster each host belongs to (review H3)
            ClusterOf = @{
                'root@10.20.0.21' = @{ name = 'acme-lab'; 'cluster-id' = 'acmelab0clusterid001' }
                'root@10.0.0.31'     = @{ name = 'lab2'; 'cluster-id' = 'abcdef0123456789abcd' }
            }
            # the docker host's recorded cluster-ids (re-review R2/R6): cid -> identity; acme-lab's file is
            # /etc/overvisor/pve/cluster-id, the others' /etc/overvisor/pve/<cid>/cluster-id
            Records   = @{}
            RecordCa  = @{}   # cid -> ca-sha256:<hex>, the second line of a standalone node's record (V2)
            RecordLinks= @{}   # cids whose cluster-id is a symlink (V4)
            LinkAtWrite = $false   # a symlink planted between the read and the write (V4)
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
            '^pvesh get /storage ' { return & $j @($W.Storage) }
            '^pvesh get /cluster/status --output-format json$' {
                $c = $W.ClusterOf[$W.PveTargets[$W.PveTargets.Count - 1]]
                if ($c['standalone']) {
                    # A standalone node: no cluster row, one node row (re-review R6).
                    return & $j @(@{ type = 'node'; id = "node/$($c['node'])"; name = $c['node']; nodeid = 0; ip = '10.0.0.31'; online = 1; local = 1 })
                }
                return & $j @(@{ type = 'cluster'; id = 'cluster'; name = $c.name; 'cluster-id' = $c.'cluster-id'; nodes = 2; quorate = 1; version = 3 })
            }
            '^cat /etc/pve/pve-root-ca.pem$' {
                # Each host has its own CA (verification V2): ClusterOf[host].ca, else one derived from the host.
                $t = $W.PveTargets[$W.PveTargets.Count - 1]
                $seed = if ($W.ClusterOf[$t] -and $W.ClusterOf[$t]['ca']) { $W.ClusterOf[$t]['ca'] } else { "fake CA of $t" }
                return & $ok "-----BEGIN CERTIFICATE-----`n$([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($seed)))`n-----END CERTIFICATE-----`n"
            }
            '^pveum role list ' { return & $j @($W.Roles.Keys | ForEach-Object { @{ roleid = $_; privs = $W.Roles[$_]; special = 0 } }) }
            '^pveum role (add|modify) ' { $W.Roles[$Words[3]] = (Get-Opt $Words '--privs'); return & $ok '' }
            '^pveum user list ' { return & $j @($W.Users | ForEach-Object { @{ userid = $_; enable = 1 } }) }
            '^pveum user add ' { $W.Users += $Words[3]; return & $ok '' }
            '^pveum acl list ' { return & $j @($W.Acls) }
            '^pveum acl modify ' {
                $type = if (Get-Opt $Words '--users') { 'user' } else { 'token' }
                $ugid = if ($type -eq 'user') { Get-Opt $Words '--users' } else { Get-Opt $Words '--tokens' }
                if ($type -eq 'token' -and -not $W.Tokens.ContainsKey(($ugid -split '!')[1])) { return [pscustomobject]@{ Out = ''; Err = 'no such token'; Exit = 255 } }
                $existing = @($W.Acls | Where-Object { $_.path -eq $Words[3] -and $_.roleid -eq (Get-Opt $Words '--roles') -and $_.ugid -eq $ugid -and $_.type -eq $type })
                foreach ($e in $existing) { [void]$W.Acls.Remove($e) }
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
                if ($W.ExtraPriv) { $perm['/vms'][$W.ExtraPriv] = 1 }
                if ($null -ne $W.AccessPerm) { $perm['/access'] = @{}; $perm['/access/groups'] = $W.AccessPerm.Clone() }
                return & $j $perm
            }
        }
        throw "fake node1: unexpected command: $cmd"
    }

    function Invoke-FakeDocker([string]$cmd, $InputText) {
        $W = $script:World
        $ok = { param($out) [pscustomobject]@{ Out = [string]$out; Err = ''; Exit = 0 } }
        $hash = { param($c) (Get-Sha256Hex $c) }
        $fileAt = { param($p) if ($W.File -and $W.File.Path -eq $p) { $W.File } else { $null } }
        $parentOk = { param($p) $W.Dirs.ContainsKey(($p -replace '/[^/]+$', '')) }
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
            '^sudo -n install -d -o 10098 -g 10098 -m 0750 (/etc/overvisor/pve/[a-z0-9-]+)$' {
                $W.Dirs[$Matches[1]] = '10098:10098:750'
                return & $ok ''
            }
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
            # PESTER-01 F1: the ops-token is inspected and written by python3 through one O_NOFOLLOW fd (the programs
            # themselves run for real under /bin/sh in RecordCommands.Tests.ps1); here only their effect on the World.
            '(?s)^sudo -n timeout 30 python3 -I -c .import errno, hashlib, os, stat, sys\npath = sys\.argv\[1\]\n.*. (/etc/overvisor/pve/\S+)$' {
                $f = & $fileAt $Matches[1]
                if (-not $f) { return & $ok 'missing' }
                if ($f.ContainsKey('Bad')) { return & $ok "!$($f.Bad)" }
                return & $ok "$($f.Mode) $(& $hash $f.Content)"
            }
            '(?s)^sudo -n timeout 30 python3 -I -c .import base64, errno, hashlib, os, stat, sys\nact, path = .*. (install|install-new|chown) (/etc/overvisor/pve/\S+) (\d+) (\d+) 0([0-7]+)$' {
                $act = $Matches[1]; $path = $Matches[2]; $mode = "$($Matches[3]):$($Matches[4]):$($Matches[5])"
                $f = & $fileAt $path
                if ($act -ne 'chown' -and $W.FailOn -eq 'install') { return [pscustomobject]@{ Out = ''; Err = 'sudo: a password is required'; Exit = 1 } }
                if ($act -eq 'install-new') {
                    if ($f) { return [pscustomobject]@{ Out = ''; Err = "$path exists, but it did not when it was inspected"; Exit = 3 } }
                    if (-not (& $parentOk $path)) { return [pscustomobject]@{ Out = ''; Err = 'FileNotFoundError'; Exit = 1 } }
                    $f = @{ Path = $path; Content = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($InputText.Trim())); Mode = $mode }
                    $W.File = $f
                } else {
                    if (-not $f) { return [pscustomobject]@{ Out = ''; Err = "$path does not exist"; Exit = 3 } }
                    if ($f.ContainsKey('Bad')) { return [pscustomobject]@{ Out = ''; Err = "$path is a $($f.Bad)"; Exit = 3 } }
                    $f.Mode = $mode
                    if ($act -eq 'install') {
                        # In place: the inode stays (what the bind mount into overvisor-api needs).
                        $f.Content = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($InputText.Trim()))
                        $f.Inplace = $true
                    }
                }
                if ($W.ContainsKey('FileBack') -and $path -like $W.FileBack.Path) { return & $ok ($W.FileBack.Back -f (& $hash $f.Content)) }
                return & $ok "$($f.Mode):1 $(& $hash $f.Content)"
            }
            '^sudo -n chown 10098:10098 (\S+) && sudo -n chmod 0750 ' { $W.Dirs[$Matches[1]] = '10098:10098:750'; return & $ok '' }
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
        $script:World.Calls.Add([pscustomobject]@{ Exe = $Exe; Arguments = $Arguments; HasInput = $HasInput })
        $r = switch ($Exe) {
            'ssh' {
                $target = $Arguments[4]
                if ($target -eq 'admin@10.20.0.68') { Invoke-FakeDocker $Arguments[5] $InputText }
                elseif ($script:World.ClusterOf.ContainsKey($target)) {   # a fake Proxmox host of this World (10.0.0.21: V2's second standalone host)
                    $script:World.PveTargets.Add($target)
                    Invoke-FakePve (Split-ShWords $Arguments[5]) $InputText
                }
                else { throw "unexpected ssh target $target" }
            }
            'op' { Invoke-FakeOp $Arguments $InputText }
            default { throw "unexpected exe $Exe" }
        }
        if ($r.Exit -ne 0 -and -not $AllowFail) { throw "$What failed (exit $($r.Exit)): $($r.Err)" }
        $r
    }

    function Get-FakeCaSha256([string]$Seed) {
        'ca-sha256:' + (([System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Seed)) | ForEach-Object { $_.ToString('x2') }) -join '')
    }

    function Invoke-Run([switch]$DryRun, [string]$ClusterId = 'acme-lab', [string]$PveHost = 'root@10.20.0.21', [switch]$Standalone, [switch]$NodeConfig, [switch]$SdnConfig) {
        # Everything the script prints (Write-Host is stream 6), so the tests can check what was shown.
        $out = Invoke-Main -DryRun:$DryRun -Standalone:$Standalone -NodeConfig:$NodeConfig -SdnConfig:$SdnConfig -ClusterId $ClusterId -PveHost $PveHost 6>&1
        ($out | ForEach-Object { [string]$_ }) -join "`n"
    }

    $script:Mutating = '\b(add|modify|delete|remove|create|install|chown|chmod|tee|umask|rm|mv|mktemp)\b'
    function Get-MutatingCalls { @($script:World.Calls | Where-Object { ($_.Arguments -join ' ') -match $script:Mutating }) }
}

Describe 'Text helper' {
    It 'turns $null into an empty string' { Text $null | Should -BeExactly '' }
    It 'joins and trims arrays of lines' { Text @('  a', 'b  ') | Should -BeExactly "a`nb" }
    It 'trims a plain string' { Text "x`n" | Should -BeExactly 'x' }
}

Describe 'Format-ShWord' {
    It 'leaves safe words alone' { Format-ShWord 'VM.Audit,VM.Snapshot' | Should -BeExactly 'VM.Audit,VM.Snapshot' }
    It 'quotes words with spaces, bangs and quotes' {
        Format-ShWord 'overvisor-ops@pve!console' | Should -BeExactly "'overvisor-ops@pve!console'"
        Format-ShWord "it's here" | Should -BeExactly "'it'\''s here'"
    }
}

Describe 'Set-OvervisorOpsToken against a fake cluster' {
    BeforeEach {
        $script:World = New-World
        Mock Invoke-Native {
            Invoke-Fake -Exe $Exe -Arguments $Arguments -InputText $InputText -AllowFail:$AllowFail -What $What -HasInput $PesterBoundParameters.ContainsKey('InputText')
        }
        $env:OP_SERVICE_ACCOUNT_TOKEN = 'ops_fake_service_account'
    }
    AfterEach { Remove-Item Env:OP_SERVICE_ACCOUNT_TOKEN -ErrorAction SilentlyContinue }

    It 'creates the three roles exactly, the user, its ACLs, the token and both copies of the secret' {
        $out = Invoke-Run
        $W = $script:World
        ($W.Roles.OvervisorOps -split ',' | Sort-Object) | Should -Be ($script:Roles.OvervisorOps | Sort-Object)
        $W.Roles.OvervisorCluster | Should -BeExactly 'Sys.Audit,Sys.Console,Sys.Modify'
        $W.Roles.OvervisorIsoAdmin | Should -BeExactly 'Datastore.Allocate'
        $W.Users | Should -Contain 'overvisor-ops@pve'
        $want = @('/ OvervisorCluster 0', '/mapping OvervisorOps 1', '/nodes OvervisorOps 1', '/sdn/zones/localnetwork OvervisorOps 1',
            '/storage/backup-a OvervisorOps 1', '/storage/local OvervisorIsoAdmin 1', '/storage/local OvervisorOps 1',
            '/storage/local-lvm OvervisorOps 1', '/storage/san-vm OvervisorOps 1', '/vms OvervisorOps 1')
        foreach ($kind in 'user', 'token') {
            $got = @($W.Acls | Where-Object type -EQ $kind | ForEach-Object { "$($_.path) $($_.roleid) $($_.propagate)" } | Sort-Object)
            $got | Should -Be $want
        }
        $W.Tokens.console.privsep | Should -Be 1
        $W.File.Content | Should -BeExactly $script:FakeSecret
        $W.File.Mode | Should -BeExactly '10098:10098:400'
        $W.OpItems['overvisor-pve-ops-token'] | Should -BeExactly $script:FakeSecret
        $W.LastItem.fields.value | Should -Contain 'overvisor-ops@pve!console'
        ($W.LastItem.fields | Where-Object id -EQ 'notesPlain').value | Should -Match 'pveum user token remove overvisor-ops@pve console'
        $out | Should -Match 'PASS: 29 privileges'
    }

    It 'NET-01: the role for the nodes only with -NodeConfig, and a run without it takes it away and says so' {
        $node = { @($script:World.Acls | Where-Object roleid -EQ 'OvervisorNode' | ForEach-Object { "$($_.type) $($_.path) $($_.propagate)" } | Sort-Object) }
        $out = Invoke-Run
        $script:World.Roles.Keys | Should -Not -Contain 'OvervisorNode'
        $out | Should -Not -Match 'OvervisorNode|node_config'
        $out = Invoke-Run -DryRun -NodeConfig
        $out | Should -Match 'would: ACL /nodes OvervisorNode propagate=1 for user'
        & $node | Should -BeNullOrEmpty
        $out = Invoke-Run -NodeConfig
        $script:World.Roles.OvervisorNode | Should -BeExactly 'Sys.Modify'
        & $node | Should -Be @('token /nodes 1', 'user /nodes 1')
        $out | Should -Match '"node_config":\s*true'
        $out | Should -Match 'PASS'
        $out | Should -Not -Match 'mint token'   # the token stays, and so does the running API
        $script:World.Calls.Clear()
        Invoke-Run -NodeConfig | Should -Match 'Nothing to change'
        Get-MutatingCalls | Should -BeNullOrEmpty
        $out = Invoke-Run -DryRun
        $out | Should -Match 'without -NodeConfig this run takes the role OvervisorNode away'
        (& $node).Count | Should -Be 2
        $out = Invoke-Run
        $out | Should -Match 'without -NodeConfig this run takes the role OvervisorNode away'
        & $node | Should -BeNullOrEmpty
        @($script:World.Acls | Where-Object { $_.path -eq '/nodes' -and $_.roleid -eq 'OvervisorOps' }).Count | Should -Be 2
        $script:Roles.Keys | Should -Not -Contain 'OvervisorNode'
    }

    It 'SDN-01: the role for SDN only with -SdnConfig, independent of -NodeConfig, and a run without it takes it away and says so' {
        $sdn = { @($script:World.Acls | Where-Object roleid -EQ 'OvervisorSdn' | ForEach-Object { "$($_.type) $($_.path) $($_.propagate)" } | Sort-Object) }
        $out = Invoke-Run
        $script:World.Roles.Keys | Should -Not -Contain 'OvervisorSdn'
        $out | Should -Not -Match 'OvervisorSdn|sdn_config'
        Invoke-Run -DryRun -SdnConfig | Should -Match 'would: ACL /sdn OvervisorSdn propagate=1 for user'
        & $sdn | Should -BeNullOrEmpty
        $out = Invoke-Run -SdnConfig
        $script:World.Roles.OvervisorSdn | Should -BeExactly 'SDN.Allocate'
        $script:World.Roles.Keys | Should -Not -Contain 'OvervisorNode'
        & $sdn | Should -Be @('token /sdn 1', 'user /sdn 1')
        $out | Should -Match '"sdn_config":\s*true'
        $out | Should -Not -Match 'node_config'
        $out | Should -Match 'PASS'
        $out | Should -Not -Match 'mint token'
        $script:World.Calls.Clear()
        Invoke-Run -SdnConfig | Should -Match 'Nothing to change'
        Get-MutatingCalls | Should -BeNullOrEmpty
        Invoke-Run -DryRun | Should -Match 'does not have any more: SDN\.Allocate'
        $out = Invoke-Run -NodeConfig
        $out | Should -Match 'without -SdnConfig this run takes the role OvervisorSdn away'
        & $sdn | Should -BeNullOrEmpty
        $script:Roles.Keys | Should -Not -Contain 'OvervisorSdn'
    }

    It 'never puts the secret on a command line or in the output' {
        $out = Invoke-Run
        foreach ($c in $script:World.Calls) { ($c.Arguments -join ' ') | Should -Not -Match ([regex]::Escape($script:FakeSecret)) }
        $out | Should -Not -Match ([regex]::Escape($script:FakeSecret))
        $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($script:FakeSecret))
        foreach ($c in $script:World.Calls) { ($c.Arguments -join ' ') | Should -Not -Match ([regex]::Escape($b64)) }
        # The two writes that carry it get it on stdin.
        @($script:World.Calls | Where-Object { $_.HasInput }).Count | Should -Be 2
    }

    It 'a second run changes nothing' {
        $null = Invoke-Run
        $script:World.Calls.Clear()
        $out = Invoke-Run
        Get-MutatingCalls | Should -BeNullOrEmpty
        $out | Should -Match 'Nothing to change'
        $out | Should -Match 'PASS'
    }

    It '-DryRun reads everything and changes nothing' {
        $out = Invoke-Run -DryRun
        Get-MutatingCalls | Should -BeNullOrEmpty
        $out | Should -Match 'would: create role OvervisorOps'
        $out | Should -Match 'would: create user overvisor-ops@pve'
        $out | Should -Match 'would: mint token overvisor-ops@pve!console'
        $out | Should -Match 'would: ACL / OvervisorCluster propagate=0 for token'
        $script:World.Roles.Keys | Should -Not -Contain 'OvervisorOps'
        $script:World.File | Should -BeNullOrEmpty
    }

    It '-DryRun after a real run reports nothing to change and checks the live privileges' {
        $null = Invoke-Run
        $script:World.Calls.Clear()
        $out = Invoke-Run -DryRun
        Get-MutatingCalls | Should -BeNullOrEmpty
        $out | Should -Match 'Nothing to change'
        $out | Should -Match 'PASS'
    }

    It 'sets a drifted role back to exactly its list' {
        $script:World.Roles.OvervisorCluster = 'Sys.Audit,Sys.Console,Sys.Modify,Permissions.Modify'
        $out = Invoke-Run
        $script:World.Roles.OvervisorCluster | Should -BeExactly 'Sys.Audit,Sys.Console,Sys.Modify'
        $out | Should -Match 'removes: Permissions.Modify'
    }

    It 'removes ACL lines for the user that are not in the plan' {
        $script:World.Users += 'overvisor-ops@pve'
        $script:World.Acls.Add([pscustomobject]@{ path = '/access'; roleid = 'PVEAdmin'; type = 'user'; ugid = 'overvisor-ops@pve'; propagate = 1 })
        $null = Invoke-Run
        @($script:World.Acls | Where-Object path -EQ '/access') | Should -BeNullOrEmpty
    }

    It 'removes the token again when a step after minting fails, and says so' {
        $script:World.FailOn = 'op create'
        $err = $null
        try { $null = Invoke-Run } catch { $err = $_.Exception.Message }
        $err | Should -Match 'the token was removed again'
        $err | Should -Match 'not signed in'
        $script:World.Tokens.Keys | Should -Not -Contain 'console'
        $err | Should -Not -Match ([regex]::Escape($script:FakeSecret))
    }

    It 'removes the token again when docker host refuses the file' {
        $script:World.FailOn = 'install'
        { Invoke-Run } | Should -Throw '*the token was removed again*'
        $script:World.Tokens.Keys | Should -Not -Contain 'console'
        $script:World.OpItems.Count | Should -Be 0
    }

    It 'remints when the token exists but its secret cannot be read back' {
        $null = Invoke-Run
        $script:World.File = $null
        $script:World.Calls.Clear()
        $out = Invoke-Run
        $out | Should -Match 'remint token'
        @($script:World.Calls | Where-Object { ($_.Arguments -join ' ') -match 'pveum user token remove' }).Count | Should -Be 1
        $script:World.File.Content | Should -BeExactly $script:FakeSecret
        $out | Should -Match 'PASS'
    }

    # PESTER-01 F1: Set-ProtectedFile checks what the writer's own fd reads back (content, owner, mode, links); the fake's
    # writer is always right, so make it report a wrong file and the run must fail.
    It 'F1: a ops-token whose read-back after the write is <Name> fails the run' -ForEach @(
        @{ Name = 'another content'; Back = '10098:10098:400:1 0000000000000000000000000000000000000000000000000000000000000000'; Msg = '*does not hold what was written (sha256 differs)*' }
        @{ Name = 'mode 0644'; Back = '10098:10098:644:1 {0}'; Msg = '*is 10098:10098:644:1 (uid:gid:mode:links), expected 10098:10098:400:1*' }
        @{ Name = 'owned by root'; Back = '0:0:400:1 {0}'; Msg = '*is 0:0:400:1 (uid:gid:mode:links), expected 10098:10098:400:1*' }
        @{ Name = 'two links'; Back = '10098:10098:400:2 {0}'; Msg = '*is 10098:10098:400:2 (uid:gid:mode:links), expected 10098:10098:400:1*' }
        @{ Name = 'no answer'; Back = ''; Msg = '*no read-back from writing *ops-token*' }
    ) {
        $script:World.FileBack = @{ Path = '*/ops-token'; Back = $Back }
        { Invoke-Run } | Should -Throw $Msg
    }

    It 'remints into the existing file in place (same inode) when only the 1Password item is missing' {
        $null = Invoke-Run
        $script:World.OpItems.Clear()
        $script:World.Calls.Clear()
        $out = Invoke-Run
        $out | Should -Match 'remint token'
        $cmds = @($script:World.Calls | Where-Object Exe -EQ 'ssh' | ForEach-Object { $_.Arguments[5] })
        # PESTER-01 F1: the in-place rewrite is python3's `install` (O_NOFOLLOW fd, same inode), no longer tee; a new file
        # would be `install-new` (O_CREAT|O_EXCL). Same meaning as before: rewritten in place once, never created anew.
        @($cmds | Where-Object { $_ -cmatch "' install /etc/overvisor/pve/ops-token 10098 10098 0400$" }).Count | Should -Be 1
        @($cmds | Where-Object { $_ -match 'install-new /etc/overvisor/pve/ops-token|tee /etc/overvisor/pve/ops-token' }) | Should -BeNullOrEmpty
        $script:World.File.Inplace | Should -BeTrue
        $script:World.File.Mode | Should -BeExactly '10098:10098:400'
        $out | Should -Match 'PASS'
    }

    It 'says the old token is gone when minting fails during a remint (removal inside the try)' {
        $null = Invoke-Run
        $script:World.OpItems.Clear()
        $script:World.FailOn = 'token add'
        $err = $null
        try { $null = Invoke-Run } catch { $err = $_.Exception.Message }
        $err | Should -Match 'after the old token was removed and before a new one existed'
        $err | Should -Match 'boom'
        $script:World.Tokens.Keys | Should -Not -Contain 'console'
    }

    It 'says nothing was changed when minting a first token fails' {
        $script:World.FailOn = 'token add'
        { Invoke-Run } | Should -Throw '*before anything was changed*'
    }

    It 'fixes the file mode without reminting' {
        $null = Invoke-Run
        $script:World.File.Mode = '0:0:644'
        $script:World.Calls.Clear()
        $out = Invoke-Run
        $out | Should -Match 'fix owner/mode'
        @($script:World.Calls | Where-Object { ($_.Arguments -join ' ') -match 'token (add|remove)' }) | Should -BeNullOrEmpty
    }

    # PESTER-01 review F7: the ops-token's owner/mode fix-up is a change, so -DryRun only announces it. Without this case,
    # a Set-ProtectedFile -OwnerAndModeOnly moved out of its Step (a chown/chmod on a dry run) went unnoticed.
    It 'F7: -DryRun with the right ops-token but a wrong owner/mode announces the fix-up and changes nothing' {
        $null = Invoke-Run
        $script:World.File.Mode = '0:0:644'
        $script:World.Calls.Clear()
        $out = Invoke-Run -DryRun
        Get-MutatingCalls | Should -BeNullOrEmpty
        $script:World.File.Mode | Should -BeExactly '0:0:644' -Because '-DryRun must not chown/chmod the ops-token'
        $out | Should -Match 'would: fix owner/mode of /etc/overvisor/pve/ops-token \(is 0:0:644\)'
        $script:World.Calls.Clear()
        $out = Invoke-Run
        $out | Should -Match 'doing: fix owner/mode of /etc/overvisor/pve/ops-token'
        $script:World.File.Mode | Should -BeExactly '10098:10098:400'
    }

    It 'has no built-in host, vault or cluster, and refuses to run without -DockerHost before calling any host' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot/Set-OvervisorOpsToken.ps1", [ref]$null, [ref]$null)
        foreach ($p in $ast.ParamBlock.Parameters) { $p.DefaultValue | Should -BeNullOrEmpty -Because "-$($p.Name.VariablePath.UserPath) must have no default value of one site" }
        foreach ($k in 'DockerHost', 'Vault', 'DefaultCluster', 'DefaultClusterUuid', 'DefaultPveHost') { $script:SiteDefaults[$k] | Should -BeExactly '' }
        try {
            Set-Site @{ DefaultCluster = 'acme-lab'; DefaultPveHost = 'root@10.20.0.21' }
            { Invoke-Run } | Should -Throw '*-DockerHost is required*'
        } finally { Set-Site $script:TestSite }
        $script:World.Calls.Count | Should -Be 0
    }

    It 'passes - as the last argument of op item create, with the item JSON on stdin' {
        $null = Invoke-Run
        $create = @($script:World.Calls | Where-Object { $_.Exe -eq 'op' -and $_.Arguments[0] -eq 'item' -and $_.Arguments[1] -eq 'create' })
        $create.Count | Should -Be 1
        $create[0].Arguments[-1] | Should -BeExactly '-'
        $create[0].HasInput | Should -BeTrue
        ($create[0].Arguments -join ' ') | Should -Not -Match ([regex]::Escape($script:FakeSecret))
    }

    It 'passes when pveum lists /access paths on which the token holds nothing' {
        $script:World.AccessPerm = @{}
        $out = Invoke-Run
        $out | Should -Match 'PASS: 29 privileges'
        $out | Should -Not -Match 'privileges on /access'
    }

    It 'fails the check when a path under /access holds a privilege' {
        $null = Invoke-Run
        $script:World.AccessPerm = @{ 'Sys.Audit' = 1 }
        { Invoke-Run } | Should -Throw '*effective privileges do not match*'
    }

    It 'fails the check when the token has a privilege that is not expected' {
        $null = Invoke-Run
        $script:World.ExtraPriv = 'User.Modify'
        { Invoke-Run } | Should -Throw '*effective privileges do not match*'
    }

    It 'sets OP_SERVICE_ACCOUNT_TOKEN aside for op, and restores it, also after a failure' {
        $null = Invoke-Run
        $script:World.SaSeen | Should -Not -Contain 'ops_fake_service_account'
        $env:OP_SERVICE_ACCOUNT_TOKEN | Should -BeExactly 'ops_fake_service_account'
        $script:World = New-World
        $script:World.FailOn = 'op create'
        { Invoke-Run } | Should -Throw
        $env:OP_SERVICE_ACCOUNT_TOKEN | Should -BeExactly 'ops_fake_service_account'
    }
    It 'acme-lab (the default) keeps the paths and names it had before CLU-01' {
        $out = Invoke-Run
        $W = $script:World
        $W.File.Path | Should -BeExactly '/etc/overvisor/pve/ops-token'
        @($W.OpItems.Keys) | Should -Be @('overvisor-pve-ops-token')
        $W.Dirs.Keys | Should -Not -Contain '/etc/overvisor/pve/acme-lab'
        # No token directory for acme-lab. Since W1 the cluster-id record lives in /etc/overvisor/pve/.records/acme-lab
        # (root 0755), which is not acme-lab's token directory: the only install -d is that record directory.
        @($W.Calls | Where-Object { ($_.Arguments -join ' ') -match 'install -d -o 10098|/etc/overvisor/pve/acme-lab\b' }) | Should -BeNullOrEmpty
        @($W.Calls | Where-Object { ($_.Arguments -join ' ') -match 'install -d' } | ForEach-Object { $_.Arguments[5] }) |
            Should -Be @('sudo -n install -d -o 0 -g 0 -m 0755 /etc/overvisor/pve/.records /etc/overvisor/pve/.records/acme-lab')
        @($W.PveTargets | Select-Object -Unique) | Should -Be @('root@10.20.0.21')
        ($W.LastItem.fields | Where-Object id -EQ 'hostname').value | Should -BeExactly 'https://10.20.0.21:8006'
        $out | Should -Match '"ops_token_id":\s*"overvisor-ops@pve!console"'
        $out | Should -Match '"ops_token_file":\s*"/run/secrets/pve_ops_token"'
    }

    It 'a acme-lab re-run with the files from before CLU-01 in place changes nothing' {
        $null = Invoke-Run
        $script:World.Calls.Clear()
        $out = Invoke-Run -ClusterId 'acme-lab'
        Get-MutatingCalls | Should -BeNullOrEmpty
        $out | Should -Match 'Nothing to change'
    }

    It 'another cluster gets its own directory, file and 1Password item, and its own fragment' {
        $out = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        $W = $script:World
        $W.Dirs['/etc/overvisor/pve/lab2'] | Should -BeExactly '10098:10098:750'
        $W.File.Path | Should -BeExactly '/etc/overvisor/pve/lab2/ops-token'
        $W.File.Mode | Should -BeExactly '10098:10098:400'
        $W.File.Content | Should -BeExactly $script:FakeSecret
        @($W.OpItems.Keys) | Should -Be @('overvisor-pve-ops-token-lab2')
        $W.OpItems['overvisor-pve-ops-token-lab2'] | Should -BeExactly $script:FakeSecret
        ($W.LastItem.fields | Where-Object id -EQ 'hostname').value | Should -BeExactly 'https://10.0.0.31:8006'
        @($W.PveTargets | Select-Object -Unique) | Should -Be @('root@10.0.0.31')
        $out | Should -Match '"ops_token_file":\s*"/run/secrets/pve/lab2/ops-token"'
        $out | Should -Match 'PASS: 29 privileges'
        $out | Should -Not -Match ([regex]::Escape($script:FakeSecret))
    }

    It 'another cluster: a second run changes nothing' {
        $null = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        $script:World.Calls.Clear()
        $out = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        Get-MutatingCalls | Should -BeNullOrEmpty
        $out | Should -Match 'Nothing to change'
    }

    It 'another cluster: -DryRun creates no directory and changes nothing' {
        $out = Invoke-Run -DryRun -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        Get-MutatingCalls | Should -BeNullOrEmpty
        $out | Should -Match 'would: create directory /etc/overvisor/pve/lab2'
        $script:World.Dirs.Keys | Should -Not -Contain '/etc/overvisor/pve/lab2'
        $script:World.File | Should -BeNullOrEmpty
    }

    It 'another cluster: sets a drifted directory mode back' {
        $null = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        $script:World.Dirs['/etc/overvisor/pve/lab2'] = '0:0:755'
        $out = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        $out | Should -Match 'fix owner/mode of directory'
        $script:World.Dirs['/etc/overvisor/pve/lab2'] | Should -BeExactly '10098:10098:750'
    }

    It 'refuses a -ClusterId that is not a slug, before calling any host (<_>)' -ForEach @('Lab2', '2lab', 'a', 'lab_2', 'lab2/../x', 'lab 2', "lab2`n", ('x' * 32), '') {
        { Invoke-Run -ClusterId $_ } | Should -Throw '*not a slug*'
        $script:World.Calls.Count | Should -Be 0
    }

    It 'validates -ClusterId on the script''s own parameter too (case-sensitive; no default: the run takes -DefaultCluster)' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot/Set-OvervisorOpsToken.ps1", [ref]$null, [ref]$null)
        $param = $ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'ClusterId' }
        $param.DefaultValue | Should -BeNullOrEmpty
        $attr = $param.Attributes | Where-Object { $_.TypeName.Name -eq 'ValidatePattern' }
        $re = $attr.PositionalArguments[0].Value
        'lab2' | Should -Match $re
        'Lab2' | Should -Not -Match $re
        ('x' * 32) | Should -Not -Match $re
    }
}

# CLU-01 review, finding H3: a token must never be written for another cluster than the one named.
Describe 'CLU-01 review' {
    BeforeEach {
        $script:World = New-World
        Mock Invoke-Native {
            Invoke-Fake -Exe $Exe -Arguments $Arguments -InputText $InputText -AllowFail:$AllowFail -What $What -HasInput $PesterBoundParameters.ContainsKey('InputText')
        }
    }

    It 'FINDING H3: -ClusterId lab2 without -PveHost must not remint acme-lab''s ops token into lab2''s file' {
        # acme-lab is set up and healthy.
        $null = Invoke-Run
        $script:World.Calls.Clear()
        # The operator adds lab2 and forgets -PveHost: the default is acme-lab's node1. acme-lab already has
        # overvisor-ops@pve!console, lab2's file does not exist, so the script "remints" acme-lab's token (acme-lab's
        # running API loses its writes) and installs acme-lab's new ops secret as lab2's, which the API then sends to
        # lab2's endpoints. Expected: refused before any host is changed (e.g. -PveHost required for a cluster other
        # than acme-lab, and the host's /cluster/status checked against the cluster being configured).
        { Invoke-Run -ClusterId 'lab2' } | Should -Throw
        @($script:World.Calls | Where-Object { ($_.Arguments -join ' ') -match 'token remove|token add' }) | Should -BeNullOrEmpty
    }

    # Review fixes (H3, L3)
    It 'H3: the refusal names acme-lab and comes before any change on the host' {
        { Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.20.0.21' } | Should -Throw '*is a node of acme-lab*'
        @($script:World.Calls | Where-Object { ($_.Arguments -join ' ') -match 'pveum (role|user|acl) (add|modify|delete|remove)|token (add|remove)|tee|install' }) | Should -BeNullOrEmpty
    }

    It 'H3: -ClusterId acme-lab on a host of another cluster is refused' {
        { Invoke-Run -ClusterId 'acme-lab' -PveHost 'root@10.0.0.31' } | Should -Throw '*is not a node of acme-lab*'
        @($script:World.Calls | Where-Object { ($_.Arguments -join ' ') -match 'token (add|remove)' }) | Should -BeNullOrEmpty
    }

    It 'H3: -PveHost is required for a cluster other than acme-lab, before calling any host' {
        { Invoke-Main -ClusterId 'lab2' } | Should -Throw '*-PveHost is required*'
        $script:World.Calls.Count | Should -Be 0
    }

    It 'H3: acme-lab still defaults -PveHost to node1' {
        $null = Invoke-Main -ClusterId 'acme-lab' 6>&1
        @($script:World.PveTargets | Select-Object -Unique) | Should -Be @('root@10.20.0.21')
    }

    It 'L3: a -PveHost that is not user@host never reaches ssh (<_>)' -ForEach @('-oProxyCommand=x', 'root@', 'node1', 'root@-x') {
        { Invoke-Run -ClusterId 'lab2' -PveHost $_ } | Should -Throw '*not user@host*'
        $script:World.Calls.Count | Should -Be 0
    }

    # A regression test: the FINDING it names is fixed.
    It 'FINDING R2: -ClusterId lab3 with a node of lab2 must not remint lab2''s ops token into lab3''s file' {
        # lab2 is set up (its ops token exists, its docker host file too). The operator adds lab3 and copies the lab2
        # command line without changing -PveHost. The identity check only knows acme-lab's cluster-id, and a name
        # mismatch ('lab2' vs 'lab3') is only a warning, so Set-Token finds "token exists, file missing" and
        # REMINTS lab2's token (lab2's API loses its writes) and stores lab2's new secret as lab3's.
        $null = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        $script:World.Calls.Clear()
        { Invoke-Run -ClusterId 'lab3' -PveHost 'root@10.0.0.31' } | Should -Throw
        @($script:World.Calls | Where-Object { ($_.Arguments -join ' ') -match 'token (add|remove)' }) | Should -BeNullOrEmpty
    }

    It 'FINDING R6: a /cluster/status answer without a cluster-id is accepted for any -ClusterId but acme-lab' {
        # Fail-open: an empty or odd answer (no cluster row, or one without cluster-id) passes the acme-lab check.
        $null = Invoke-Run
        $script:World.Calls.Clear()
        $script:World.ClusterOf['root@10.20.0.21'] = @{ name = $null; 'cluster-id' = $null }
        { Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.20.0.21' } | Should -Throw
        @($script:World.Calls | Where-Object { ($_.Arguments -join ' ') -match 'token (add|remove)' }) | Should -BeNullOrEmpty
    }

    # Re-review fixes (R2, R6): the cluster-ids recorded on the docker host.
    It 'R2: refuses, on -DryRun too, a host whose cluster-id is recorded for another -ClusterId' {
        $null = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        $script:World.Calls.Clear()
        { Invoke-Run -DryRun -ClusterId 'lab3' -PveHost 'root@10.0.0.31' } | Should -Throw '*is a node of lab2*'
        Get-MutatingCalls | Should -BeNullOrEmpty
        $script:World.Dirs.Keys | Should -Not -Contain '/etc/overvisor/pve/lab3'
    }

    It 'R2: refuses a -ClusterId whose recorded cluster-id differs from the host''s, before any change' {
        $script:World.Records['lab2'] = 'zzzzzzzzzzzzzzzzzzzz'
        { Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31' } | Should -Throw '*is not a node of lab2*'
        Get-MutatingCalls | Should -BeNullOrEmpty
    }

    It 'R2: records the cluster-id when a run first succeeds, acme-lab and the others alike in .records (W1)' {
        $out = Invoke-Run
        $script:World.Records['acme-lab'] | Should -BeExactly 'acmelab0clusterid001'
        $out | Should -Match 'record cluster-id acmelab0clusterid001 for acme-lab on the docker host \(/etc/overvisor/pve/\.records/acme-lab/cluster-id'
        $null = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        $script:World.Records['lab2'] | Should -BeExactly 'abcdef0123456789abcd'
        $script:World.Calls.Clear()
        $out = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        Get-MutatingCalls | Should -BeNullOrEmpty
        $out | Should -Match 'ok: /etc/overvisor/pve/\.records/lab2/cluster-id records abcdef0123456789abcd'
    }

    It 'R2: a dry run records nothing, and a failed run records nothing' {
        $out = Invoke-Run -DryRun -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        $out | Should -Match 'would: record cluster-id abcdef0123456789abcd for lab2'
        $script:World.Records.Count | Should -Be 0
        $script:World.FailOn = 'op create'
        { Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31' } | Should -Throw '*the token was removed again*'
        $script:World.Records.Count | Should -Be 0
    }

    It 'R2: a record for acme-lab that is not acme-lab''s cluster-id refuses every run' {
        $script:World.Records['acme-lab'] = 'abcdef0123456789abcd'
        { Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31' } | Should -Throw '*records a cluster-id for acme-lab that is not -DefaultClusterUuid*'
        Get-MutatingCalls | Should -BeNullOrEmpty
    }

    It 'R6: a standalone node is refused without -Standalone, on -DryRun too' {
        $script:World.ClusterOf['root@10.0.0.31'] = @{ standalone = $true; node = 'solo' }
        { Invoke-Run -DryRun -ClusterId 'edge' -PveHost 'root@10.0.0.31' } | Should -Throw '*-Standalone*'
        Get-MutatingCalls | Should -BeNullOrEmpty
    }

    It 'R6: with -Standalone a new -ClusterId goes on, records standalone:`<node`>, and a re-run changes nothing' {
        $script:World.ClusterOf['root@10.0.0.31'] = @{ standalone = $true; node = 'solo' }
        $out = Invoke-Run -Standalone -ClusterId 'edge' -PveHost 'root@10.0.0.31'
        $out | Should -Match 'PASS'
        $script:World.Records['edge'] | Should -BeExactly 'standalone:solo'
        $script:World.Calls.Clear()
        $out = Invoke-Run -Standalone -ClusterId 'edge' -PveHost 'root@10.0.0.31'
        Get-MutatingCalls | Should -BeNullOrEmpty
        $out | Should -Match 'Nothing to change'
        # the same node under another id is refused
        { Invoke-Run -Standalone -ClusterId 'edge2' -PveHost 'root@10.0.0.31' } | Should -Throw '*is a node of edge*'
    }

    It 'R6: -Standalone does not let a host without a cluster-id stand in for a recorded cluster' {
        $null = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        $script:World.ClusterOf['root@10.0.0.31'] = @{ standalone = $true; node = 'solo' }
        $script:World.Calls.Clear()
        { Invoke-Run -Standalone -ClusterId 'lab2' -PveHost 'root@10.0.0.31' } | Should -Throw '*is not a node of lab2*'
        { Invoke-Run -Standalone -ClusterId 'acme-lab' -PveHost 'root@10.0.0.31' } | Should -Throw '*is not a node of acme-lab*'
        Get-MutatingCalls | Should -BeNullOrEmpty
    }

    It 'R2: the identity check prints no secret' {
        $null = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        $err = $null
        try { $null = Invoke-Run -ClusterId 'lab3' -PveHost 'root@10.0.0.31' } catch { $err = $_.Exception.Message }
        $err | Should -Not -Match ([regex]::Escape($script:FakeSecret))
    }

    It 'refuses the reserved ids (acme-lab''s file names), before calling any host (<_>)' -ForEach @('cluster-id', 'token', 'ops-token') {
        { Invoke-Run -ClusterId $_ -PveHost 'root@10.0.0.31' } | Should -Throw '*reserved*'
        $script:World.Calls.Count | Should -Be 0
    }

    It 'the script passes its own command line to Invoke-Main, not the dot-source defaults' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot/Set-OvervisorOpsToken.ps1", [ref]$null, [ref]$null)
        $last = $ast.EndBlock.Statements[-1].Extent.Text
        $last | Should -Match '\$c = \$script:CommandLine'
        $last | Should -Match '\$run\.ClusterId = \$c\[''ClusterId''\]'
        $last | Should -Match 'Standalone = \[bool\]\$c\[''Standalone''\]'
        $last | Should -Match 'NodeConfig = \[bool\]\$c\[''NodeConfig''\]'
        $last | Should -Match 'SdnConfig = \[bool\]\$c\[''SdnConfig''\]'
        $last | Should -Match 'Set-Site \(Get-SiteSettings \$c '
        $first = ($ast.EndBlock.Statements | Where-Object { $_.Extent.Text -match '^foreach \(\$k in \$PSBoundParameters' } | Select-Object -First 1)
        $defaults = ($ast.EndBlock.Statements | Where-Object { $_.Extent.Text -match "^\`$script:ClusterId = 'example'" } | Select-Object -First 1)
        $first.Extent.StartOffset | Should -BeLessThan $defaults.Extent.StartOffset
    }

    # A regression test: the FINDING it names is fixed.
    It 'FINDING V2: -Standalone accepts a DIFFERENT standalone host that has the same node name as the recorded one' {
        # Standalone identity is standalone:<node name>. Node names are not unique across separate installs ('pve' is
        # common), so a wrong -PveHost for a re-run of edge is taken for edge: a token is minted on the wrong host and
        # its secret written into edge's file, which the API then sends to edge's endpoints.
        $script:World.ClusterOf['root@10.0.0.31'] = @{ standalone = $true; node = 'pve' }
        $script:World.ClusterOf['root@10.0.0.21'] = @{ standalone = $true; node = 'pve' }
        $null = Invoke-Run -Standalone -ClusterId 'edge' -PveHost 'root@10.0.0.31'
        $script:World.Records['edge'] | Should -BeExactly 'standalone:pve'
        { Invoke-Run -Standalone -ClusterId 'edge' -PveHost 'root@10.0.0.21' } | Should -Throw
    }

    # ---- verification fixes V2, V4 ---------------------------------------------------------------------------------

    It 'V2: a standalone record holds the node name and the SHA-256 of the host''s CA certificate' {
        $script:World.ClusterOf['root@10.0.0.31'] = @{ standalone = $true; node = 'pve' }
        $null = Invoke-Run -Standalone -ClusterId 'edge' -PveHost 'root@10.0.0.31'
        $script:World.Records['edge'] | Should -BeExactly 'standalone:pve'
        $script:World.RecordCa['edge'] | Should -BeExactly (Get-FakeCaSha256 'fake CA of root@10.0.0.31')
    }

    It 'V2: another standalone host with the same node name is a different node: refused as edge, set up as a new id' {
        $script:World.ClusterOf['root@10.0.0.31'] = @{ standalone = $true; node = 'pve' }
        $script:World.ClusterOf['root@10.0.0.21'] = @{ standalone = $true; node = 'pve' }
        $null = Invoke-Run -Standalone -ClusterId 'edge' -PveHost 'root@10.0.0.31'
        $script:World.Calls.Clear()
        { Invoke-Run -Standalone -ClusterId 'edge' -PveHost 'root@10.0.0.21' } | Should -Throw '*is not a node of edge*'
        Get-MutatingCalls | Should -BeNullOrEmpty
        $out = Invoke-Run -Standalone -ClusterId 'edge2' -PveHost 'root@10.0.0.21'
        $out | Should -Match 'PASS'
        $script:World.RecordCa['edge2'] | Should -BeExactly (Get-FakeCaSha256 'fake CA of root@10.0.0.21')
        # the same host (same CA) under a third id is refused
        { Invoke-Run -Standalone -ClusterId 'edge3' -PveHost 'root@10.0.0.21' } | Should -Throw '*is a node of edge2*'
    }

    It 'V2: a record in the old standalone:`<node`> form is refused with an explanation, on -DryRun too (<_>)' -ForEach @('edge', 'edge2') {
        $script:World.ClusterOf['root@10.0.0.31'] = @{ standalone = $true; node = 'pve' }
        $script:World.Records['edge'] = 'standalone:pve'
        { Invoke-Run -DryRun -Standalone -ClusterId $_ -PveHost 'root@10.0.0.31' } | Should -Throw '*old form*remove /etc/overvisor/pve/.records/edge/cluster-id*'
        Get-MutatingCalls | Should -BeNullOrEmpty
    }

    It 'V2: a CA line on a record that is not standalone, or a malformed one, refuses every run' {
        $script:World.Records['lab2'] = 'abcdef0123456789abcd'
        $script:World.RecordCa['lab2'] = 'ca-sha256:' + ('a' * 64)
        { Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31' } | Should -Throw '*cannot be read*'
        $script:World.Records['lab2'] = 'standalone:pve'
        $script:World.RecordCa['lab2'] = 'ca-sha256:xyz'
        { Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31' } | Should -Throw '*cannot be read*'
        Get-MutatingCalls | Should -BeNullOrEmpty
    }

    It 'V4: the record is written to a temp file in the same directory and moved with mv -T, never through a symlink' {
        $null = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        $writes = @($script:World.Calls | Where-Object { ($_.Arguments -join ' ') -match 'mktemp' } | ForEach-Object { $_.Arguments[5] })
        $writes.Count | Should -Be 1
        # W1: in .records/lab2 (root-only), mktemp there, chmod, mv -T; never a fixed temp name, never `> <record path>`
        $writes[0] | Should -BeLike 'sudo -n sh -c ''cd /etc/overvisor/pve/.records/lab2 && if `[ -L cluster-id `]; then *exit 3; fi && *t=$(mktemp .cluster-id.XXXXXX) && printf * > "$t" && chmod 0444 "$t" && mv -T "$t" cluster-id'''
        $writes[0] | Should -Not -Match '> /etc/overvisor'
        $writes[0] | Should -Not -Match '\$\$|set -C|umask'
        $script:World.Records['lab2'] | Should -BeExactly 'abcdef0123456789abcd'
    }

    It 'V4: a cluster-id that is a symlink refuses before any change (-DryRun too), and at write time fails the run' {
        $script:World.RecordLinks['lab2'] = $true
        # W1 replaced the V4 message "is a symlink" with one refusal for every kind, naming the kind.
        { Invoke-Run -DryRun -ClusterId 'lab2' -PveHost 'root@10.0.0.31' } | Should -Throw '*/etc/overvisor/pve/.records/lab2/cluster-id is not a regular root-owned 0444 cluster-id record (symlink)*'
        Get-MutatingCalls | Should -BeNullOrEmpty
        # planted between the read and the write: the write refuses, the run fails, nothing is recorded
        $script:World.RecordLinks.Clear()
        $script:World.LinkAtWrite = $true
        { Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31' } | Should -Throw '*cluster-id is a symlink*'
        $script:World.Records.ContainsKey('lab2') | Should -BeFalse
    }
    # ---- verification fix W1: records in a directory only root can write -------------------------------------------

    It 'W1: the first record goes into .records/`<cid`>, created root 0755, never into the token directory' {
        $null = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        $script:World.Dirs['/etc/overvisor/pve/.records/lab2'] | Should -BeExactly '0:0:755'
        $cmds = @($script:World.Calls | Where-Object Exe -EQ 'ssh' | ForEach-Object { $_.Arguments[5] })
        @($cmds | Where-Object { $_ -match 'install -d -o 0 -g 0 -m 0755 /etc/overvisor/pve/\.records /etc/overvisor/pve/\.records/lab2$' }).Count | Should -Be 1
        @($cmds | Where-Object { $_ -match 'cd /etc/overvisor/pve/lab2 |> /etc/overvisor/pve/lab2/' }).Count | Should -Be 0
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
        { Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31' } | Should -Throw '*/etc/overvisor/pve/.records/lab2/cluster-id does not hold the record (0:0 0444, one link) after writing it*'
    }

    It 'W1: records in the old places are read, then moved into .records by a passing run (not by -DryRun)' {
        $script:World.LegacyRecords['acme-lab'] = 'acmelab0clusterid001'
        $script:World.LegacyRecords['lab2'] = 'abcdef0123456789abcd'
        $script:World.Dirs['/etc/overvisor/pve/lab2'] = '10098:10098:750'
        # the old record still protects lab2 before the move
        { Invoke-Run -DryRun -ClusterId 'lab3' -PveHost 'root@10.0.0.31' } | Should -Throw '*is a node of lab2*'
        $null = Invoke-Run -DryRun -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        Get-MutatingCalls | Should -BeNullOrEmpty
        $script:World.LegacyRecords.Count | Should -Be 2
        $null = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        $script:World.LegacyRecords.Count | Should -Be 0
        $script:World.Records['acme-lab'] | Should -BeExactly 'acmelab0clusterid001'
        $script:World.Records['lab2'] | Should -BeExactly 'abcdef0123456789abcd'
        $script:World.Calls.Clear()
        $out = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        Get-MutatingCalls | Should -BeNullOrEmpty
        $out | Should -Match 'Nothing to change'
    }

    It 'W1: a standalone record keeps its CA line when it is moved' {
        $script:World.LegacyRecords['edge'] = 'standalone:pve'
        $script:World.LegacyCa['edge'] = 'ca-sha256:' + ('b' * 64)
        $null = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        $script:World.Records['edge'] | Should -BeExactly 'standalone:pve'
        $script:World.RecordCa['edge'] | Should -BeExactly ('ca-sha256:' + ('b' * 64))
    }

    It 'W1: a record that is not a regular root-owned 0444 file refuses every run, -DryRun too, naming only its path (<_>)' -ForEach @('symlink', 'not-regular', 'not-root-0444', 'changed-while-read', 'too-large', 'unreadable') {
        $script:World.LegacyRecords['lab2'] = @{ Bad = $_ }
        { Invoke-Run -DryRun -ClusterId 'lab2' -PveHost 'root@10.0.0.31' } | Should -Throw "*/etc/overvisor/pve/lab2/cluster-id is not a regular root-owned 0444 cluster-id record ($_)*"
        $script:World.LegacyRecords.Clear()
        $script:World.RecordBad['lab2'] = $_
        { Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31' } | Should -Throw "*/etc/overvisor/pve/.records/lab2/cluster-id is not a regular*"
        Get-MutatingCalls | Should -BeNullOrEmpty
    }

    It 'W1: an unparsable record is refused without printing its content' {
        $script:World.Records['lab2'] = 'pve-secret-0123456789'
        $script:World.RecordCa['lab2'] = 'not-a-fingerprint'
        $err = $null
        try { $null = Invoke-Run -DryRun -ClusterId 'lab2' -PveHost 'root@10.0.0.31' } catch { $err = $_.Exception.Message }
        $err | Should -Match 'cannot be read \(its content is not shown\)'
        $err | Should -Not -Match 'pve-secret|not-a-fingerprint'
    }

    It 'W1: an old and a new record for the same id that differ refuse the run' {
        $script:World.LegacyRecords['lab2'] = 'abcdef0123456789abcd'
        $script:World.Records['lab2'] = 'zzzzzzzzzzzzzzzzzzzz'
        { Invoke-Run -DryRun -ClusterId 'lab2' -PveHost 'root@10.0.0.31' } | Should -Throw '*two different cluster-id records for*lab2*'
        Get-MutatingCalls | Should -BeNullOrEmpty
    }

    It 'W1: the read opens each record once and checks it through that open file; the write checks the directory' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot/Set-OvervisorOpsToken.ps1", [ref]$null, [ref]$null)
        $text = $ast.Extent.Text
        # PESTER-01 (CLU-01 X1): the shell open `exec 3<"$f"` followed a symlink planted after its -L test; the read is
        # now python3 opening with O_NOFOLLOW|O_NONBLOCK and checking through fstat (test 'X1: ...' below).
        $text | Should -Match ([regex]::Escape('fd = os.open(f, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)'))
        $text | Should -Match ([regex]::Escape('st = os.fstat(fd)'))
        $text | Should -Match ([regex]::Escape('[ -n ""`$(find . -mindepth 1 ! -name cluster-id'))
        $text | Should -Match ([regex]::Escape('[ ""`$(pwd -P)"" != ""$dir"" ]'))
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
Describe 'GEN-01: site settings and secret store (Set-OvervisorOpsToken)' {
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
        $f = $script:World.File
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
        $script:World.File = $null
        $out = Invoke-Run -ClusterId 'lab2' -PveHost 'root@10.0.0.31'
        $out | Should -Match 'doing: remint token .* is missing on the docker host'
        ($script:World.File).Content | Should -BeExactly $script:FakeSecret
    }

    It 'File store: a failed write removes the token again' {
        Set-Site @{ DockerHost = 'admin@10.20.0.68' }
        $script:World.FailOn = 'install'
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
