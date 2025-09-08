Param(
  [string]$RepoName = "Hairex",
  [string]$Description = "Hairex: unified pentest toolkit (ports, wifi, subdomains, brute, sniffer, hashes, xss)",
  [string]$UserName = "BengaminButton",
  [string]$UserEmail = "zerqwex@gmail.com",
  [switch]$Private = $false
)

$ErrorActionPreference = 'Stop'

function Require-Cmd { param([string]$cmd) if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { Write-Error "Required tool missing: $cmd"; exit 1 } }
Require-Cmd git
Start-Sleep -Seconds 2

if (-not $Env:GITHUB_TOKEN) { Write-Error "GITHUB_TOKEN not set"; exit 1 }
Start-Sleep -Seconds 2

Set-Location -Path (Join-Path $PSScriptRoot ".")
Start-Sleep -Seconds 2

if (-not (Test-Path .git)) { git init | Out-Null }
Start-Sleep -Seconds 2

git config user.name $UserName
git config user.email $UserEmail
Start-Sleep -Seconds 2

git add -A
Start-Sleep -Seconds 2

try { git commit -m "feat: Hairex initial release" | Out-Null } catch { }
Start-Sleep -Seconds 2

git branch -M main
Start-Sleep -Seconds 2

$Headers = @{ Authorization = "token $Env:GITHUB_TOKEN"; "User-Agent" = "hairex-publish"; Accept = "application/vnd.github+json" }
$UserResp = Invoke-RestMethod -Method GET -Uri "https://api.github.com/user" -Headers $Headers
$Login = $UserResp.login
if (-not $Login) { Write-Error "Cannot resolve GitHub login"; exit 1 }
Start-Sleep -Seconds 2

$RepoApi = "https://api.github.com/user/repos"
$Body = @{ name=$RepoName; description=$Description; private=[bool]$Private } | ConvertTo-Json
try { $CreateResp = Invoke-RestMethod -Method POST -Uri $RepoApi -Headers $Headers -Body $Body; Start-Sleep -Seconds 2 } catch { Write-Host "Repo may already exist, continue..." }

$RemoteUrl = "https://github.com/$Login/$RepoName.git"
if (-not (git remote | Select-String -SimpleMatch "origin" -ErrorAction SilentlyContinue)) { git remote add origin $RemoteUrl } else { git remote set-url origin $RemoteUrl }
Start-Sleep -Seconds 2

git push -u origin main
Start-Sleep -Seconds 2

$TopicsApi = "https://api.github.com/repos/$Login/$RepoName/topics"
$TopicsHeaders = @{ Authorization = "token $Env:GITHUB_TOKEN"; "User-Agent" = "hairex-publish"; Accept = "application/vnd.github.mercy-preview+json" }
$TopicsBody = @{ names = @("security","pentest","wifi","scanner","subdomains","bruteforce","sniffer","hashes","xss","cli","python") } | ConvertTo-Json
try { Invoke-RestMethod -Method PUT -Uri $TopicsApi -Headers $TopicsHeaders -Body $TopicsBody | Out-Null } catch { }
Start-Sleep -Seconds 2

$Tag = "v1.0.0"
try { git tag -a $Tag -m "Hairex v1.0.0" } catch { }
Start-Sleep -Seconds 2
try { git push origin $Tag } catch { }
Start-Sleep -Seconds 2

$RelApi = "https://api.github.com/repos/$Login/$RepoName/releases"
$RelBody = @{ tag_name=$Tag; name="Hairex v1.0.0"; body="Initial release of Hairex unified pentest toolkit."; draft=$false; prerelease=$false } | ConvertTo-Json
try { Invoke-RestMethod -Method POST -Uri $RelApi -Headers $Headers -Body $RelBody | Out-Null } catch { }
Start-Sleep -Seconds 2

Write-Host "Done: https://github.com/$Login/$RepoName"
