#!/usr/bin/env pwsh
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptVersion = '1.0.0'
$DefaultSeparators = '!@#$%&*?+='
$DefaultWordlistPath = Join-Path $PSScriptRoot 'wordlist.txt'

function Fail {
    param([string]$Message)
    [Console]::Error.WriteLine("Error: $Message")
    exit 1
}

function Show-Usage {
    @"
Usage: pwgen.ps1 [options]

Options:
  -c, --count <N>           Number of passwords to generate (default: 1)
  -l, --length <N>          Exact password length, minimum 8
      --min-length <N>      Minimum password length (default: 18)
      --max-length <N>      Maximum password length (default: 32)
  -w, --words <N>           Number of words to use, 2-6
      --separators <CHARS>  Separator characters (default: !@#$%&*?+=)
  -j, --json                Output JSON
  -m, --metadata            Show length, word count, and entropy
      --min-entropy <BITS>  Minimum entropy bits (default: 60.0)
      --wordlist <PATH>     Plain-text wordlist path (default: wordlist.txt)
      --version             Show version
  -h, --help                Show help
"@
}

function Parse-Integer {
    param(
        [string]$Name,
        [string]$Value
    )

    $parsed = 0
    if (-not [int]::TryParse($Value, [ref]$parsed)) {
        Fail "$Name must be an integer"
    }
    if ($parsed -lt 0) {
        Fail "$Name must be non-negative"
    }
    return $parsed
}

function Parse-Double {
    param(
        [string]$Name,
        [string]$Value
    )

    $parsed = 0.0
    if (-not [double]::TryParse(
            $Value,
            [Globalization.NumberStyles]::Float,
            [Globalization.CultureInfo]::InvariantCulture,
            [ref]$parsed
        )) {
        Fail "$Name must be a number"
    }
    return $parsed
}

function Read-OptionValue {
    param(
        [string]$Name,
        [string[]]$RawArgs,
        [ref]$Index
    )

    if ($Index.Value + 1 -ge $RawArgs.Count) {
        Fail "$Name requires a value"
    }
    $Index.Value++
    return $RawArgs[$Index.Value]
}

function Test-Ascii {
    param([string]$Value)

    foreach ($ch in $Value.ToCharArray()) {
        if ([int][char]$ch -gt 127) {
            return $false
        }
    }
    return $true
}

function Get-Options {
    param([string[]]$RawArgs)

    $options = [ordered]@{
        Count        = 1
        Length       = $null
        MinLength    = 18
        MaxLength    = 32
        Words        = $null
        Separators   = $DefaultSeparators
        Json         = $false
        Metadata     = $false
        MinEntropy   = 60.0
        WordlistPath = $DefaultWordlistPath
        LengthSet    = $false
        MinLengthSet = $false
        MaxLengthSet = $false
    }

    for ($i = 0; $i -lt $RawArgs.Count; $i++) {
        $arg = $RawArgs[$i]
        $lower = $arg.ToLowerInvariant()
        $indexRef = [ref]$i

        if ($arg -match '^(--count|-count)=(.+)$') {
            $options.Count = Parse-Integer '--count' $Matches[2]
        } elseif ($arg -match '^(--length|-length)=(.+)$') {
            $options.Length = Parse-Integer '--length' $Matches[2]
            $options.LengthSet = $true
        } elseif ($arg -match '^(--min-length|-min-length|-minlength)=(.+)$') {
            $options.MinLength = Parse-Integer '--min-length' $Matches[2]
            $options.MinLengthSet = $true
        } elseif ($arg -match '^(--max-length|-max-length|-maxlength)=(.+)$') {
            $options.MaxLength = Parse-Integer '--max-length' $Matches[2]
            $options.MaxLengthSet = $true
        } elseif ($arg -match '^(--words|-words)=(.+)$') {
            $options.Words = Parse-Integer '--words' $Matches[2]
        } elseif ($arg -match '^(--separators|-separators)=(.*)$') {
            $options.Separators = $Matches[2]
        } elseif ($arg -match '^(--min-entropy|-min-entropy|-minentropy)=(.+)$') {
            $options.MinEntropy = Parse-Double '--min-entropy' $Matches[2]
        } elseif ($arg -match '^(--wordlist|-wordlist)=(.+)$') {
            $options.WordlistPath = $Matches[2]
        } elseif ($lower -in @('-h', '--help', '-help', '/?')) {
            Show-Usage
            exit 0
        } elseif ($lower -in @('--version', '-version')) {
            "pwgen.ps1 $ScriptVersion"
            exit 0
        } elseif ($lower -in @('-c', '--count', '-count')) {
            $options.Count = Parse-Integer '--count' (Read-OptionValue '--count' $RawArgs $indexRef)
            $i = $indexRef.Value
        } elseif ($lower -in @('-l', '--length', '-length')) {
            $options.Length = Parse-Integer '--length' (Read-OptionValue '--length' $RawArgs $indexRef)
            $options.LengthSet = $true
            $i = $indexRef.Value
        } elseif ($lower -in @('--min-length', '-min-length', '-minlength')) {
            $options.MinLength = Parse-Integer '--min-length' (Read-OptionValue '--min-length' $RawArgs $indexRef)
            $options.MinLengthSet = $true
            $i = $indexRef.Value
        } elseif ($lower -in @('--max-length', '-max-length', '-maxlength')) {
            $options.MaxLength = Parse-Integer '--max-length' (Read-OptionValue '--max-length' $RawArgs $indexRef)
            $options.MaxLengthSet = $true
            $i = $indexRef.Value
        } elseif ($lower -in @('-w', '--words', '-words')) {
            $options.Words = Parse-Integer '--words' (Read-OptionValue '--words' $RawArgs $indexRef)
            $i = $indexRef.Value
        } elseif ($lower -in @('--separators', '-separators')) {
            $options.Separators = Read-OptionValue '--separators' $RawArgs $indexRef
            $i = $indexRef.Value
        } elseif ($lower -in @('-j', '--json', '-json')) {
            $options.Json = $true
        } elseif ($lower -in @('-m', '--metadata', '-metadata')) {
            $options.Metadata = $true
        } elseif ($lower -in @('--min-entropy', '-min-entropy', '-minentropy')) {
            $options.MinEntropy = Parse-Double '--min-entropy' (Read-OptionValue '--min-entropy' $RawArgs $indexRef)
            $i = $indexRef.Value
        } elseif ($lower -in @('--wordlist', '-wordlist')) {
            $options.WordlistPath = Read-OptionValue '--wordlist' $RawArgs $indexRef
            $i = $indexRef.Value
        } else {
            Fail "unknown option '$arg'"
        }
    }

    return $options
}

$script:Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$script:RngBytes = New-Object byte[] 4

function Get-SecureInt {
    param([int]$MaxExclusive)

    if ($MaxExclusive -le 0) {
        Fail 'internal error: random bound must be positive'
    }

    $max = [uint64]$MaxExclusive
    $range = ([uint64][uint32]::MaxValue) + 1
    $limit = $range - ($range % $max)

    do {
        $script:Rng.GetBytes($script:RngBytes)
        $value = [uint64][BitConverter]::ToUInt32($script:RngBytes, 0)
    } while ($value -ge $limit)

    return [int]($value % $max)
}

function Get-SecureRange {
    param(
        [int]$Min,
        [int]$Max
    )

    return $Min + (Get-SecureInt ($Max - $Min + 1))
}

function Shuffle-Array {
    param([object[]]$Items)

    $result = @($Items)
    for ($i = $result.Count - 1; $i -gt 0; $i--) {
        $j = Get-SecureInt ($i + 1)
        $tmp = $result[$i]
        $result[$i] = $result[$j]
        $result[$j] = $tmp
    }
    return $result
}

function Choose-One {
    param([object[]]$Items)

    if ($Items.Count -eq 0) {
        Fail 'internal error: cannot choose from an empty set'
    }
    return $Items[(Get-SecureInt $Items.Count)]
}

function Get-Log2 {
    param([double]$Value)
    return [Math]::Log($Value, 2.0)
}

function Get-MinWordCountForEntropy {
    param(
        [double]$MinEntropy,
        [int]$SeparatorCount
    )

    if ($MinEntropy -le 0.0) {
        return 2
    }

    for ($n = 2; $n -le 6; $n++) {
        $wordBits = 9.0 * $n
        $sepBits = if ($SeparatorCount -gt 1) { (Get-Log2 $SeparatorCount) * ($n - 1) } else { 0.0 }
        $paddingBits = Get-Log2 10.0
        if ($SeparatorCount -gt 1) {
            $paddingBits += Get-Log2 $SeparatorCount
        }
        $styleBits = switch ($n) {
            2 { 2.6 }
            3 { 2.6 }
            4 { 4.2 }
            5 { 5.2 }
            6 { 5.8 }
            default { 2.6 }
        }

        if (($wordBits + $sepBits + $paddingBits + $styleBits) -ge $MinEntropy) {
            return $n
        }
    }

    return 6
}

function Get-BasePasswordLength {
    param([string[]]$Words)

    $wordChars = 0
    foreach ($word in $Words) {
        $wordChars += $word.Length
    }
    return $wordChars + [Math]::Max(0, $Words.Count - 1)
}

function Select-WordsForLength {
    param(
        [string[]]$AllowedWords,
        [int]$WordCount,
        [int]$TargetLength
    )

    $separatorChars = $WordCount - 1
    $minPadding = 1
    $charBudgetMax = [Math]::Max(0, $TargetLength - $separatorChars - $minPadding)
    $charBudgetMin = $WordCount * 3

    for ($try = 0; $try -lt 10; $try++) {
        $words = New-Object System.Collections.Generic.List[string]
        $used = @{}
        while ($words.Count -lt $WordCount) {
            $idx = Get-SecureInt $AllowedWords.Count
            if (-not $used.ContainsKey($idx)) {
                $used[$idx] = $true
                [void]$words.Add($AllowedWords[$idx])
            }
        }

        $totalLength = 0
        foreach ($word in $words) {
            $totalLength += $word.Length
        }
        if ($totalLength -ge $charBudgetMin -and $totalLength -le $charBudgetMax) {
            return @($words)
        }
    }

    $selected = New-Object System.Collections.Generic.List[string]
    $usedWords = @{}
    $remainingBudgetMax = $charBudgetMax
    $remainingBudgetMin = $charBudgetMin

    for ($i = 0; $i -lt $WordCount; $i++) {
        $wordsLeft = $WordCount - $i
        $minForOthers = ($wordsLeft - 1) * 3
        $maxForOthers = ($wordsLeft - 1) * 12

        $wordMinLength = [Math]::Max(3, $remainingBudgetMin - $maxForOthers)
        $wordMaxLength = [Math]::Min(15, [Math]::Max(0, $remainingBudgetMax - $minForOthers))

        $candidates = @($AllowedWords | Where-Object {
                $_.Length -ge $wordMinLength -and $_.Length -le $wordMaxLength -and
                -not $usedWords.ContainsKey($_)
            })

        if ($candidates.Count -gt 0) {
            $word = [string](Choose-One $candidates)
        } else {
            $word = [string](Choose-One $AllowedWords)
        }

        $usedWords[$word] = $true
        $remainingBudgetMax = [Math]::Max(0, $remainingBudgetMax - $word.Length)
        $remainingBudgetMin = [Math]::Max(0, $remainingBudgetMin - $word.Length)
        [void]$selected.Add($word)
    }

    return @($selected)
}

function Get-EffectivePool {
    param(
        [hashtable]$LengthCounts,
        [string[]]$SelectedWords
    )

    if ($SelectedWords.Count -eq 0) {
        return 1
    }

    $logSum = 0.0
    foreach ($word in $SelectedWords) {
        $len = $word.Length
        $candidates = if ($LengthCounts.ContainsKey($len)) { [int]$LengthCounts[$len] } else { 1 }
        $logSum += Get-Log2 ([Math]::Max(1, $candidates))
    }

    $averageLog = $logSum / $SelectedWords.Count
    return [Math]::Max(1, [int][Math]::Floor([Math]::Pow(2.0, $averageLog)))
}

function Convert-WordStyle {
    param(
        [string]$Word,
        [int]$Style
    )

    switch ($Style) {
        0 { return $Word.ToUpperInvariant() }
        1 { return $Word.ToLowerInvariant() }
        default {
            if ($Word.Length -eq 0) {
                return ''
            }
            return $Word.Substring(0, 1).ToUpperInvariant() + $Word.Substring(1)
        }
    }
}

function Test-AdjacentDuplicate {
    param([int[]]$Styles)

    for ($i = 0; $i -lt $Styles.Count - 1; $i++) {
        if ($Styles[$i] -eq $Styles[$i + 1]) {
            return $true
        }
    }
    return $false
}

function Convert-Words {
    param([string[]]$Words)

    $styles = @(0, 1, 2)
    $styles = @(Shuffle-Array $styles)

    if ($Words.Count -ge 4) {
        $repeatStyle = [int](Choose-One $styles)
        $assigned = New-Object System.Collections.Generic.List[int]
        foreach ($style in $styles) {
            [void]$assigned.Add([int]$style)
        }
        for ($i = 3; $i -lt $Words.Count; $i++) {
            [void]$assigned.Add($repeatStyle)
        }
        $assigned = @(Shuffle-Array @($assigned))
        for ($try = 0; $try -lt 20; $try++) {
            if (-not (Test-AdjacentDuplicate $assigned)) {
                break
            }
            $assigned = @(Shuffle-Array $assigned)
        }
    } else {
        $assigned = @($styles[0..($Words.Count - 1)])
    }

    $converted = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $Words.Count; $i++) {
        [void]$converted.Add((Convert-WordStyle $Words[$i] ([int]$assigned[$i])))
    }
    return @($converted)
}

function Get-RandomDigit {
    return [char](48 + (Get-SecureInt 10))
}

function Get-RandomPaddingChars {
    param(
        [char[]]$Separators,
        [int]$Count
    )

    $chars = New-Object System.Collections.Generic.List[char]
    if ($Count -eq 0) {
        return @()
    }

    [void]$chars.Add((Get-RandomDigit))
    if ($Count -ge 2) {
        [void]$chars.Add([char](Choose-One $Separators))
    }

    while ($chars.Count -lt $Count) {
        if ((Get-SecureInt 100) -lt 15) {
            [void]$chars.Add([char](Choose-One $Separators))
        } else {
            [void]$chars.Add((Get-RandomDigit))
        }
    }

    return @(Shuffle-Array @($chars))
}

function Split-PaddingIntoSlots {
    param(
        [char[]]$Padding,
        [int]$SlotCount
    )

    $slots = [string[]]::new($SlotCount)
    for ($i = 0; $i -lt $SlotCount; $i++) {
        $slots[$i] = ''
    }

    if ($SlotCount -eq 0) {
        return $slots
    }

    $paddingList = New-Object System.Collections.Generic.List[char]
    foreach ($ch in $Padding) {
        [void]$paddingList.Add([char]$ch)
    }

    $slotOrder = @(Shuffle-Array @(0..($SlotCount - 1)))
    $guaranteedSlots = [Math]::Min($SlotCount, $paddingList.Count)

    for ($i = 0; $i -lt $guaranteedSlots; $i++) {
        $slot = [int]$slotOrder[$i]
        $last = $paddingList.Count - 1
        $slots[$slot] += [string]$paddingList[$last]
        $paddingList.RemoveAt($last)
    }

    foreach ($ch in $paddingList) {
        $slot = Get-SecureInt $SlotCount
        $slots[$slot] += [string]$ch
    }

    return $slots
}

function Join-PasswordParts {
    param(
        [string[]]$Words,
        [int]$TargetLength,
        [char[]]$Separators
    )

    $paddingCount = [Math]::Max(0, $TargetLength - (Get-BasePasswordLength $Words))
    $padding = Get-RandomPaddingChars $Separators $paddingCount
    $slots = Split-PaddingIntoSlots $padding ($Words.Count + 1)

    $builder = [Text.StringBuilder]::new()
    [void]$builder.Append($slots[0])

    for ($i = 0; $i -lt $Words.Count; $i++) {
        [void]$builder.Append($Words[$i])
        if ($i -lt $Words.Count - 1) {
            [void]$builder.Append([char](Choose-One $Separators))
            [void]$builder.Append($slots[$i + 1])
        }
    }

    [void]$builder.Append($slots[$Words.Count])
    return $builder.ToString()
}

function Get-PaddingEntropy {
    param(
        [int]$SeparatorCount,
        [int]$PaddingCount
    )

    switch ($PaddingCount) {
        0 { return 0.0 }
        1 { return Get-Log2 10.0 }
        default {
            return (Get-Log2 10.0) + (Get-Log2 $SeparatorCount) + ((Get-Log2 10.0) * ($PaddingCount - 2))
        }
    }
}

function Get-EntropyBits {
    param(
        [int]$WordCount,
        [int]$SeparatorCount,
        [int]$PaddingCount,
        [int]$EffectivePool
    )

    $wordEntropy = (Get-Log2 $EffectivePool) * $WordCount
    $separatorEntropy = if ($SeparatorCount -gt 1) {
        (Get-Log2 $SeparatorCount) * ($WordCount - 1)
    } else {
        0.0
    }
    $paddingEntropy = Get-PaddingEntropy $SeparatorCount $PaddingCount
    $styleArrangements = switch ($WordCount) {
        2 { 6.0 }
        3 { 6.0 }
        4 { 18.0 }
        5 { 36.0 }
        6 { 54.0 }
        default { 6.0 }
    }
    $styleEntropy = Get-Log2 $styleArrangements

    return $wordEntropy + $separatorEntropy + $paddingEntropy + $styleEntropy
}

function New-Password {
    param(
        [string[]]$AllowedWords,
        [hashtable]$LengthCounts,
        [char[]]$Separators,
        [int]$MinLength,
        [int]$MaxLength,
        [object]$WordCountOption,
        [double]$MinEntropy
    )

    $targetLength = if ($MinLength -eq $MaxLength) {
        $MinLength
    } else {
        Get-SecureRange $MinLength $MaxLength
    }

    $hasWordCountOption = $null -ne $WordCountOption

    $minWords = if ($hasWordCountOption) {
        [int]$WordCountOption
    } else {
        Get-MinWordCountForEntropy $MinEntropy $Separators.Count
    }

    $maxByLength = [Math]::Floor($targetLength / 4)
    $maxByLength = [Math]::Max(2, [Math]::Min(6, [int]$maxByLength))
    $maxWords = if ($hasWordCountOption) { [int]$WordCountOption } else { $maxByLength }

    $wordCount = if ($minWords -ge $maxWords) {
        $maxWords
    } else {
        Get-SecureRange $minWords $maxWords
    }

    $selectedWords = Select-WordsForLength $AllowedWords $wordCount $targetLength
    $effectivePool = Get-EffectivePool $LengthCounts $selectedWords
    $transformedWords = Convert-Words $selectedWords
    $paddingCount = [Math]::Max(0, $targetLength - (Get-BasePasswordLength $transformedWords))
    $password = Join-PasswordParts $transformedWords $targetLength $Separators
    $entropy = Get-EntropyBits $wordCount $Separators.Count $paddingCount $effectivePool

    return [ordered]@{
        password     = $password
        entropy_bits = $entropy
        length       = $password.Length
        word_count   = $wordCount
    }
}

$options = Get-Options $args

if ($options.LengthSet) {
    if ($options.Length -lt 8) {
        Fail '--length must be at least 8'
    }
    if ($options.MinLengthSet -or $options.MaxLengthSet) {
        Fail '--length cannot be combined with --min-length or --max-length'
    }
}

if (-not $options.LengthSet -and $options.MinLength -gt $options.MaxLength) {
    Fail "--min-length ($($options.MinLength)) cannot exceed --max-length ($($options.MaxLength))"
}

if ($options.Count -lt 0 -or $options.Count -gt 10000) {
    Fail '--count cannot exceed 10000'
}

if ([double]::IsNaN($options.MinEntropy) -or [double]::IsInfinity($options.MinEntropy) -or $options.MinEntropy -lt 0.0) {
    Fail '--min-entropy must be a finite non-negative number'
}

if ($null -ne $options.Words -and ($options.Words -lt 2 -or $options.Words -gt 6)) {
    Fail '--words must be between 2 and 6'
}

if ($options.Separators.Length -eq 0) {
    Fail '--separators must not be empty'
}

if (-not (Test-Ascii $options.Separators)) {
    Fail '--separators must contain only ASCII characters'
}

if (-not (Test-Path -LiteralPath $options.WordlistPath)) {
    Fail "wordlist not found: $($options.WordlistPath)"
}

$blockedWords = @(
    'analog', 'adi', 'analogdevices', 'devices', 'autism', 'rape', 'nazi',
    'fuck', 'shit', 'damn', 'hell', 'ass', 'dick', 'cock', 'pussy', 'tit',
    'bitch', 'bastard', 'retard', 'cunt', 'fag', 'suicide', 'kill',
    'death', 'murder', 'slave', 'nigger', 'spic', 'chink'
)
$blockedSet = @{}
foreach ($word in $blockedWords) {
    $blockedSet[$word] = $true
}

$allWords = @(Get-Content -LiteralPath $options.WordlistPath | Where-Object { $_.Length -gt 0 })
$allowedWords = @($allWords | Where-Object { -not $blockedSet.ContainsKey($_.ToLowerInvariant()) })
if ($allowedWords.Count -eq 0) {
    Fail 'wordlist has no allowed words'
}

$requiredWords = if ($null -ne $options.Words) { [int]$options.Words } else { 6 }
if ($allowedWords.Count -lt $requiredWords) {
    Fail "wordlist must have at least $requiredWords unique words"
}

$lengthCounts = @{}
foreach ($word in $allowedWords) {
    if (-not $lengthCounts.ContainsKey($word.Length)) {
        $lengthCounts[$word.Length] = 0
    }
    $lengthCounts[$word.Length] = [int]$lengthCounts[$word.Length] + 1
}

$separatorChars = @($options.Separators.ToCharArray() | Sort-Object -Unique)
if ($separatorChars.Count -eq 0) {
    Fail '--separators must not be empty'
}

$minLength = if ($options.LengthSet) { $options.Length } else { $options.MinLength }
$maxLength = if ($options.LengthSet) { $options.Length } else { $options.MaxLength }
$wordCountOption = if ($null -ne $options.Words) { [int]$options.Words } else { $null }

$passwords = New-Object System.Collections.Generic.List[object]
for ($i = 0; $i -lt $options.Count; $i++) {
    $generated = $false
    for ($attempt = 0; $attempt -lt 100; $attempt++) {
        $result = New-Password $allowedWords $lengthCounts $separatorChars $minLength $maxLength $wordCountOption $options.MinEntropy
        if ($result.entropy_bits -ge $options.MinEntropy -and $result.length -ge $minLength -and $result.length -le $maxLength) {
            [void]$passwords.Add([pscustomobject]$result)
            $generated = $true
            break
        }
    }

    if (-not $generated) {
        Fail 'Could not generate password meeting constraints after 100 attempts'
    }
}

if ($options.Json) {
    $array = [object[]]$passwords.ToArray()
    ConvertTo-Json -InputObject $array -Depth 3
} elseif ($options.Metadata) {
    foreach ($pwd in $passwords) {
        [string]::Format(
            [Globalization.CultureInfo]::InvariantCulture,
            '{0} (length: {1}, words: {2}, entropy: {3:F1} bits)',
            $pwd.password,
            $pwd.length,
            $pwd.word_count,
            $pwd.entropy_bits
        )
    }
} else {
    foreach ($pwd in $passwords) {
        $pwd.password
    }
}
