function Get-RegistryValueData {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [AllowNull()]
        [string]$Data
    )

    $value = if ($null -eq $Data) {
        ''
    } else {
        $Data.Trim()
    }

    if (
        $value.Length -ge 2 -and
        $value[0] -eq $value[$value.Length - 1] -and
        ($value[0] -eq '"' -or $value[0] -eq "'")
    ) {
        $value = $value.Substring(1, $value.Length - 2)
    }

    if ($value -match '^\d+$') {
        return [uint32]$value
    }

    if ($value -match '^0[xX]([0-9a-fA-F]+)$') {
        return [uint32][System.Convert]::ToUInt32($Matches[1], 16)
    }

    if (
        $value -match '^([0-9a-fA-F]+)$' -and
        $value -notmatch '^\d+$'
    ) {
        return [uint32][System.Convert]::ToUInt32($Matches[1], 16)
    }

    return [string]$value
}
