#Requires -Version 7.2
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
# SPDX-License-Identifier: AGPL-3.0-or-later

# Pester tests for the parts of New-OvervisorPbsToken.ps1. Whole runs (first run, second run, dry run, -Rotate, -Remove,
# wrong host, planted links, failures) are in api/tests/test_pbs_token_scripts.py, which runs this script and the bash one
# against the same fake backup server. Nothing here talks to a real host.
#   Invoke-Pester ./scripts/New-OvervisorPbsToken.Tests.ps1 -Output Detailed

BeforeAll {
    . $PSScriptRoot/New-OvervisorPbsToken.ps1
    # No test can reach a real host: functions win over native commands in PowerShell.
    function ssh { throw "guard: a test reached ssh $($args -join ' ')" }
    function scp { throw 'guard: a test reached scp' }
    function op { throw "guard: a test reached op $($args -join ' ')" }
    function sudo { throw 'guard: a test reached sudo' }

    $script:FakeSecret = '11111111-fa4e-4000-8000-000000000001'
    $script:Pbs = 'root@10.20.0.44'

    function New-Certificate([string]$Cn, [string[]]$Dns, [int]$From = -10, [int]$To = 3650) {
        $rsa = [System.Security.Cryptography.RSA]::Create(2048)
        $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new("O=Proxmox Backup Server, CN=$Cn", $rsa,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $san = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
        $san.AddIpAddress([System.Net.IPAddress]::Loopback)
        foreach ($d in $Dns) { $san.AddDnsName($d) }
        $req.CertificateExtensions.Add($san.Build())
        $now = [DateTimeOffset]::UtcNow
        $c = $req.CreateSelfSigned($now.AddDays($From), $now.AddDays($To))
        [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $c.RawData)) + "`n"
    }
    function New-Job([string]$Id, [string]$Store, [string]$Remote, [string]$RemoteStore) {
        $j = [ordered]@{ id = $Id; store = $Store; 'remote-store' = $RemoteStore }
        if ($Remote) { $j.remote = $Remote }
        [pscustomobject]$j
    }
    function Get-Lines($Plan) { @($Plan | ForEach-Object { "$($_.Path) $($_.Role)" }) }
}

Describe 'The certificate' {
    BeforeEach { $script:PbsHost = $script:Pbs }

    It 'takes the full host name, whatever the order of the names' -ForEach @(
        @{ Cn = 'pbs-a.acme.example'; Dns = @('localhost', 'pbs-a', 'pbs-a.acme.example'); Want = 'pbs-a.acme.example' }
        @{ Cn = 'pbs-a'; Dns = @('pbs-a', 'backup.acme.example'); Want = 'backup.acme.example' }
        @{ Cn = 'pbs-a'; Dns = @('localhost', 'PBS-A'); Want = 'pbs-a' }
        @{ Cn = 'not-in-the-names.acme.example'; Dns = @('one.acme.example', 'two.acme.example'); Want = 'one.acme.example' }
    ) {
        $pem = New-Certificate $Cn $Dns
        $c = Read-ServerCertificate $pem
        $c.TlsName | Should -BeExactly $Want
        $c.Pem | Should -BeExactly $pem
        $c.Fingerprint | Should -Match '^([0-9A-F]{2}:){31}[0-9A-F]{2}\z'
    }

    It 'stops: <Like>' -ForEach @(
        @{ Dns = @('a.acme.example'); From = -20; To = -1; Like = '*expired on*Nothing was changed.' }
        @{ Dns = @('a.acme.example'); From = 2; To = 20; Like = '*valid only from*Nothing was changed.' }
        @{ Dns = @('localhost', '*.acme.example'); From = -1; To = 90; Like = '*without a host name of its own*' }
        @{ Dns = @(); From = -1; To = 90; Like = '*without a host name of its own*' }
    ) {
        $pem = New-Certificate 'a.acme.example' $Dns $From $To
        { Read-ServerCertificate $pem } | Should -Throw $Like
    }

    It '-Remove only warns: <Like>' -ForEach @(
        @{ Dns = @('a.acme.example'); From = -20; To = -1; Like = '*expired on*'; Tls = 'a.acme.example' }
        @{ Dns = @('a.acme.example'); From = 2; To = 20; Like = '*valid only from*'; Tls = 'a.acme.example' }
        @{ Dns = @('localhost'); From = -1; To = 90; Like = '*without a host name of its own*'; Tls = '(none)' }
    ) {
        $all = @(Read-ServerCertificate (New-Certificate 'a.acme.example' $Dns $From $To) -Removing 3>&1)
        $w = @($all | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
        $w.Count | Should -Be 1
        "$w" | Should -BeLike $Like
        ($all | Where-Object { $_ -isnot [System.Management.Automation.WarningRecord] }).TlsName | Should -BeExactly $Tls
    }

    It '-Remove still stops without a certificate to compare' {
        { Read-ServerCertificate 'nothing' -Removing } | Should -Throw '*holds no certificate*'
    }

    It 'never shows what is in a file that is not a certificate' {
        $text = "-----BEGIN PRIVATE KEY-----`n$($script:FakeSecret)`n-----END PRIVATE KEY-----"
        $err = $null
        try { $null = Read-ServerCertificate $text } catch { $err = $_.Exception.Message }
        $err | Should -BeLike '*holds no certificate*'
        $err | Should -Not -Match $script:FakeSecret
    }

    It 'warns when it ends soon' {
        $w = Read-ServerCertificate (New-Certificate 'a.acme.example' @('a.acme.example') -1 20) 3>&1 | Where-Object { $_ -is [System.Management.Automation.WarningRecord] }
        "$w" | Should -Match 'expires on'
    }
}

Describe 'The plan' {
    BeforeEach {
        $script:PbsHost = $script:Pbs
        $script:Stores = @([pscustomobject]@{ name = 'vault' }, [pscustomobject]@{ name = 'copy-s3' })
        $script:Jobs = @((New-Job 'vault-to-s3' 'copy-s3' '' 'vault'), (New-Job 'pull-far' 'vault' 'far-away' 'attic'))
    }

    It 'one line per datastore, and per remote that their sync jobs use' {
        Get-Lines (Get-Plan $script:Stores $script:Jobs @()) | Should -Be @('/datastore/copy-s3 DatastoreAudit', '/datastore/vault DatastoreAudit', '/remote/far-away RemoteAudit')
    }

    It 'no remote without a job that uses it, and nothing on / ever' {
        Get-Lines (Get-Plan $script:Stores @() @()) | Should -Be @('/datastore/copy-s3 DatastoreAudit', '/datastore/vault DatastoreAudit')
        Get-Lines (Get-Plan $script:Stores $script:Jobs @('copy-s3') 3>$null) | Should -Be @('/datastore/copy-s3 DatastoreAudit')
    }

    It 'names the sync job that a smaller list would hide' {
        $w = Get-Plan $script:Stores $script:Jobs @('vault') 3>&1 | Where-Object { $_ -is [System.Management.Automation.WarningRecord] }
        "$w" | Should -Match 'sync job vault-to-s3 also uses datastore copy-s3'
    }

    It 'stops: <Like>' -ForEach @(
        @{ S = @(); J = @(); W = @(); Like = '*has no datastore. Nothing*' }
        @{ S = @('vault'); J = @(); W = @('attic'); Like = '*no datastore attic (it has: vault)*' }
        @{ S = @('a;b'); J = @(); W = @(); Like = '*unexpected datastore name*' }
        @{ S = @('vault'); J = @('x y'); W = @(); Like = '*unexpected sync job*' }
    ) {
        $stores = @($S | ForEach-Object { [pscustomobject]@{ name = $_ } })
        $jobs = @($J | ForEach-Object { New-Job $_ 'vault' '' 'vault' })
        { Get-Plan $stores $jobs $W } | Should -Throw $Like
    }
}

Describe 'The effective privileges' {
    BeforeAll { $script:Plan2 = @([pscustomobject]@{ Path = '/datastore/vault'; Role = 'DatastoreAudit' }, [pscustomobject]@{ Path = '/remote/far-away'; Role = 'RemoteAudit' }) }

    It '<Name>: <Want>' -ForEach @(
        @{ Name = 'exactly the plan'; Want = $true; Perm = @{ '/datastore/vault' = @{ 'Datastore.Audit' = $true }; '/remote/far-away' = @{ 'Remote.Audit' = $true } } }
        @{ Name = 'and a path below it'; Want = $true; Perm = @{ '/datastore/vault' = @{ 'Datastore.Audit' = $true }; '/datastore/vault/team' = @{ 'Datastore.Audit' = $true }; '/remote/far-away' = @{ 'Remote.Audit' = $true } } }
        @{ Name = 'a missing path'; Want = $false; Perm = @{ '/datastore/vault' = @{ 'Datastore.Audit' = $true } } }
        @{ Name = 'not propagated'; Want = $false; Perm = @{ '/datastore/vault' = @{ 'Datastore.Audit' = $false }; '/remote/far-away' = @{ 'Remote.Audit' = $true } } }
        @{ Name = 'one privilege more'; Want = $false; Perm = @{ '/datastore/vault' = @{ 'Datastore.Audit' = $true; 'Datastore.Read' = $true }; '/remote/far-away' = @{ 'Remote.Audit' = $true } } }
        @{ Name = 'another datastore'; Want = $false; Perm = @{ '/datastore/vault' = @{ 'Datastore.Audit' = $true }; '/datastore/vault2' = @{ 'Datastore.Audit' = $true }; '/remote/far-away' = @{ 'Remote.Audit' = $true } } }
        @{ Name = 'nothing at all'; Want = $false; Perm = @{} }
    ) {
        Test-Permissions $Perm $script:Plan2 6>$null | Should -Be $Want
    }
}

Describe 'The secret' {
    It 'is read from the answer of generate-token' {
        Read-NewSecret "Result: {`n  ""tokenid"": ""overvisor@pbs!console"",`n  ""value"": ""$($script:FakeSecret)""`n}" | Should -BeExactly $script:FakeSecret
    }

    It 'is in no error: <Name>' -ForEach @(
        @{ Name = 'cut off'; Text = 'Result: { "tokenid": "overvisor@pbs!console", "value": "11111111-fa4e-4000-8000-000000000001' }
        @{ Name = 'another token'; Text = 'Result: { "tokenid": "other@pbs!console", "value": "11111111-fa4e-4000-8000-000000000001" }' }
        @{ Name = 'no JSON'; Text = '11111111-fa4e-4000-8000-000000000001' }
        @{ Name = 'something added'; Text = '{ "tokenid": "overvisor@pbs!console", "value": "11111111-fa4e-4000-8000-000000000001;x" }' }
        @{ Name = 'nothing'; Text = '' }
    ) {
        $err = $null
        try { $null = Read-NewSecret $Text } catch { $err = $_ | Out-String }
        $err | Should -Match 'the backup server returned an unexpected token'
        $err | Should -Not -Match $script:FakeSecret
    }
}

Describe 'The settings' {
    AfterEach { Set-Site @{} }

    It 'takes the settings file of the other token scripts; the command line wins' {
        $f = Join-Path $TestDrive 'site.json'
        '{"DockerHost": "admin@10.20.0.68", "Vault": "Infra", "SecretStore": "OnePassword", "DefaultCluster": "acme-lab"}' | Set-Content $f
        $s = Get-SiteSettings @{ DockerHost = 'local' } $f
        Set-Site $s
        $script:DockerHost | Should -BeExactly 'local'
        $script:Vault | Should -BeExactly 'Infra'
    }

    It 'local: the docker host''s commands run here, without ssh' -Skip:(-not $IsLinux) {
        Set-Site @{ DockerHost = 'local' }
        (Invoke-Docker -Command 'read x; echo "got $x"' -InputText 'this').Out | Should -BeExactly 'got this'
    }

    It 'the same names as the bash script' {
        $p = Get-PbsPaths 'pbs-a'
        $p.TokenFile | Should -BeExactly '/etc/overvisor/pbs/pbs-a/token'
        $p.CertFile | Should -BeExactly '/etc/overvisor/pbs/pbs-a/cert.pem'
        $sh = Get-Content -Raw "$PSScriptRoot/overvisor-token.sh"
        $sh | Should -Match ([regex]::Escape('ITEM="overvisor-pbs-token-$SERVER_ID" CONTAINER_FILE="/run/secrets/pbs/$SERVER_ID/token"'))
        $sh.Contains("PBS_DIRS_SH='$($script:DirsCommand)'") | Should -BeTrue
    }

    It 'refuses the server id <_>' -ForEach @('Pbs', 'a', '../x', 'pbs a', "pbs-a`n", '') {
        { Get-PbsPaths $_ } | Should -Throw '*not a slug*'
    }
}

Describe 'Is the token gone?' {
    It '<Name>: <Want>' -ForEach @(
        @{ Name = 'an empty list'; Exit = 0; Out = '[]'; Want = $true }
        @{ Name = 'another token'; Exit = 0; Out = '[{"token-name":"other"}]'; Want = $true }
        @{ Name = 'it is there'; Exit = 0; Out = '[{"token-name":"other"},{"token-name":"console"}]'; Want = $false }
        @{ Name = 'an error'; Exit = 1; Out = '[]'; Want = $false }
        @{ Name = 'no answer'; Exit = 0; Out = ''; Want = $false }
        @{ Name = 'cut off'; Exit = 0; Out = '[{"token-na'; Want = $false }
    ) {
        $script:Answer = [pscustomobject]@{ Out = $Out; Err = ''; Exit = $Exit }
        Mock Invoke-Pbs { $script:Answer }
        Test-TokenGone | Should -Be $Want
    }
}

# The docker host's commands under a real /bin/sh in a temp root. Not root here: "root" is this uid.
Describe 'The directories, run by /bin/sh' -Skip:(-not $IsLinux) {
    BeforeEach {
        $script:Root = "$([string](& realpath ([IO.Path]::GetTempPath())))/pm-pbs-$([guid]::NewGuid().ToString('N'))"
        $null = New-Item -ItemType Directory "$($script:Root)/etc/overvisor"
        & chmod 0755 "$($script:Root)/etc/overvisor"
        $script:Uid = [string](& id -u)
        Set-Site @{ DockerHost = 'admin@10.20.0.68' }
        $script:ServerId = 'pbs-a'
        $script:PbsHost = $script:Pbs
        $script:Paths = Get-PbsPaths 'pbs-a'
        $script:Cert = [pscustomobject]@{ Pem = "the certificate`n" }
        Mock Invoke-Docker {
            $c = ($Command -replace '^sudo -n (timeout 30 )?', '').Replace('/etc/overvisor', "$($script:Root)/etc/overvisor")
            if ($c -match '\bsudo\b') { throw "a second sudo: $Command" }
            $r = Invoke-Native -Exe 'timeout' -Arguments @('20', '/bin/sh', '-c', $c) -What $What
            [pscustomobject]@{ Out = $r.Out.Replace("$($script:Root)/etc/overvisor", '/etc/overvisor') -replace "(?m)( |^)$($script:Uid):", '${1}0:'; Err = $r.Err; Exit = $r.Exit }
        }
        function D([string]$p) { $x = "$($script:Root)/etc/overvisor/$p"; $null = New-Item -ItemType Directory -Force $x; & chmod 0755 $x; $x }
    }
    AfterEach { Set-Site @{}; if (Test-Path $script:Root) { Remove-Item -Recurse -Force $script:Root } }

    It 'both missing: they will be made' {
        Test-Directories 6>$null
        $script:DirsMissing | Should -Be @('/etc/overvisor/pbs', '/etc/overvisor/pbs/pbs-a')
    }

    It 'both there: nothing to make; a stray file and another server do not matter' {
        $null = D 'pbs'; $null = D 'pbs/pbs-a'; $null = D 'pbs/pbs-b'
        'x' | Set-Content "$($script:Root)/etc/overvisor/pbs/notes"
        Test-Directories 6>$null
        $script:DirsMissing | Should -BeNullOrEmpty
    }

    It 'refuses <Path> with mode <Mode>' -ForEach @(
        @{ Path = 'pbs'; Mode = '0775' }, @{ Path = 'pbs'; Mode = '0757' }, @{ Path = 'pbs/pbs-a'; Mode = '0770' }
    ) {
        $null = D 'pbs'; & chmod $Mode (D $Path)
        { Test-Directories 6>$null } | Should -Throw "docker host: /etc/overvisor/$Path is 0:* that only root can write*"
    }

    It 'mode <Mode>: will be opened, because the API could not enter it' -ForEach @(@{ Mode = '0700' }, @{ Mode = '0750' }, @{ Mode = '0711' }) {
        $null = D 'pbs'; & chmod $Mode (D 'pbs/pbs-a')
        Test-Directories 6>$null
        $script:DirsMissing | Should -BeNullOrEmpty
        $script:DirsClosed | Should -Be @('/etc/overvisor/pbs/pbs-a')
    }

    It 'refuses a symlink in place of the directory' {
        $null = D 'pbs'
        & ln -s $script:Root "$($script:Root)/etc/overvisor/pbs/pbs-a"
        { Test-Directories 6>$null } | Should -Throw '*/etc/overvisor/pbs/pbs-a is symlink*'
    }

    It 'refuses a server whose certificate belongs to another id' {
        $null = D 'pbs'
        [IO.File]::WriteAllText("$(D 'pbs/pbs-b')/cert.pem", "the certificate`n")
        { Test-Directories 6>$null } | Should -Throw '*is the backup server that is set up as pbs-b*'
    }
}
