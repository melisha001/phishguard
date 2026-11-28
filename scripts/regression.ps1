# PhishGuard 9-site live regression check
# Usage: .\scripts\regression.ps1 [-BaseUrl "http://localhost:8080"]
param(
    [string]$BaseUrl = "http://localhost:8080"
)

$sites = @(
    "https://en.wikipedia.org",
    "https://github.com",
    "https://example.com",
    "https://www.bbc.com",
    "https://news.ycombinator.com",
    "https://www.google.com",
    "https://www.nytimes.com",
    "https://www.ebay.com",
    "https://moviesda.sarl"
)

$results = @()
foreach ($u in $sites) {
    $body = @{ url = $u } | ConvertTo-Json
    try {
        $resp = Invoke-RestMethod -Uri "$BaseUrl/api/scan/website" -Method Post -ContentType "application/json" -Body $body -TimeoutSec 120
        $d = $resp.data
        $evSummary = if ($d.evidenceItems) {
            ($d.evidenceItems | ForEach-Object {
                $href = if ($_.declaredHref) { $_.declaredHref } else { "none" }
                $dest = if ($_.actualDestination) { $_.actualDestination } else { "none" }
                $el = if ($_.clickedElement) { $_.clickedElement } else { "none" }
                "$($_.tier) | $($_.category) | trig=$($_.trigger) | el=$el | href=$href -> dest=$dest (+$($_.scoreContribution))"
            }) -join "; "
        } else {
            "(none)"
        }
        $results += [PSCustomObject]@{
            ScanId  = $d.scanId
            Url     = $u
            Score   = $d.riskScore
            Verdict = "$($d.riskCategory) / $($d.verdict)"
            Evidence = $evSummary
        }
    } catch {
        $results += [PSCustomObject]@{
            ScanId  = "-"
            Url     = $u
            Score   = "ERR"
            Verdict = $_.Exception.Message
            Evidence = "-"
        }
    }
}

$results | Format-Table -Wrap -AutoSize
