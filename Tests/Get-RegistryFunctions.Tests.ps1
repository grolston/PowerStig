BeforeAll {
    $root = Split-Path -Parent $PSScriptRoot
    $files = Get-ChildItem -Path $root -Include '*.ps1', '*.psm1' -Recurse -File -ErrorAction SilentlyContinue
    $functionAsts = foreach ($file in $files) {
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
        if ($errors.Count -eq 0) {
            $ast.FindAll({ param($node)
                $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -like 'Get-Registry*'
            }, $true)
        }
    }
    $registryFunctionAsts = @($functionAsts |
        Group-Object -Property Name |
        ForEach-Object { $_.Group[0] })
    foreach ($functionAst in $registryFunctionAsts) {
        & ([scriptblock]::Create($functionAst.Extent.Text))
    }
    $RegistryFunctionNames = @($registryFunctionAsts | Select-Object -ExpandProperty Name)
}

Describe 'Internal Get-Registry functions' {
    It 'discovers at least one internal Get-Registry function' {
        $RegistryFunctionNames.Count | Should -BeGreaterThan 0
    }

    It 'uses the Get-Registry naming convention for every discovered function' {
        $RegistryFunctionNames | Should -BeLike 'Get-Registry*'
    }

    It 'exposes each discovered function as a PowerShell function' {
        $RegistryFunctionNames | ForEach-Object {
            $command = Get-Command -Name $_ -CommandType Function -ErrorAction SilentlyContinue
            $command | Should -Not -BeNullOrEmpty
            $command.CommandType | Should -Be 'Function'
        }
    }

    It 'has a parseable function body for every discovered function' {
        $registryFunctionAsts | ForEach-Object {
            $body = $_.Body
            $body | Should -Not -BeNullOrEmpty
            $body.Statements.Count | Should -BeGreaterThan 0
        }
    }
}
