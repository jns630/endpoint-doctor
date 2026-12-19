<#
.SYNOPSIS
    Initialize, configure, commit, and push the endpoint-doctor repository to GitHub.

.DESCRIPTION
    Run this script from inside the extracted 'endpoint-doctor' folder (or pass -ProjectDir).
    It configures local Git settings, stages all project files (respecting .gitignore),
    creates the GitHub repository via GitHub CLI (gh) if available, configures repository
    description and topics, and pushes to the 'main' branch.

.EXAMPLE
    .\push-endpoint-doctor.ps1

.EXAMPLE
    .\push-endpoint-doctor.ps1 -RepoName "endpoint-doctor" -Visibility private -GitUserName "Your Name" -GitUserEmail "you@example.com"
#>
[CmdletBinding()]
param(
    [string]$RepoName = "endpoint-doctor",
    [string]$ProjectDir = ".",
    [string]$Branch = "main",
    [ValidateSet("public", "private")]
    [string]$Visibility = "public",
    [string]$Description = "Cross-platform endpoint diagnostics and safe self-healing CLI with a Flask dashboard, SQLite audit log, and GitHub Actions CI.",
    [string]$CommitMessage = "Initial commit: Endpoint Doctor toolkit",
    [string[]]$Topics = @("python", "powershell", "bash", "flask", "sqlite", "uv", "devops", "it-automation", "github-actions"),
    [string]$GitUserName = "",
    [string]$GitUserEmail = "",
    [string]$RemoteUrl = "",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

function Invoke-Step {
    param(
        [string]$Label,
        [scriptblock]$Action
    )
    Write-Host "==> $Label" -ForegroundColor Cyan
    if ($DryRun) {
        Write-Host "    [DRY-RUN] Skipped execution." -ForegroundColor DarkGray
        return
    }
    & $Action
}

# 1. Verify Git is available
if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw "Git is not installed or not in PATH. Install Git for Windows first."
}

# 2. Move into project directory and verify key files exist
$ResolvedDir = (Resolve-Path -Path $ProjectDir).Path
Push-Location $ResolvedDir

try {
    $RequiredFiles = @(
        "pyproject.toml",
        "README.md",
        ".gitignore",
        ".github\workflows\ci.yml",
        "src\endpoint_doctor\cli.py",
        "src\endpoint_doctor\collectors\windows.ps1",
        "src\endpoint_doctor\collectors\linux.sh",
        "src\endpoint_doctor\web\app.py"
    )

    Write-Host "Checking repository files in: $ResolvedDir" -ForegroundColor Cyan
    foreach ($relPath in $RequiredFiles) {
        if (-not (Test-Path (Join-Path $ResolvedDir $relPath))) {
            throw "Expected file missing: $relPath. Run this script inside the extracted 'endpoint-doctor' folder or pass -ProjectDir."
        }
    }
    Write-Host "    All expected project files found." -ForegroundColor Green

    # 3. Initialize Git repository if needed
    if (-not (Test-Path (Join-Path $ResolvedDir ".git"))) {
        Invoke-Step "Initializing Git repository on branch '$Branch'" {
            git init -b $Branch | Out-Host
            if ($LASTEXITCODE -ne 0) {
                git init | Out-Host
                git checkout -B $Branch | Out-Host
            }
        }
    } else {
        Invoke-Step "Switching to branch '$Branch'" {
            git checkout -B $Branch | Out-Host
        }
    }

    # 4. Configure repository-local Git settings
    Invoke-Step "Applying local Git settings" {
        git config --local core.longpaths true
        git config --local pull.rebase false
        git config --local init.defaultBranch $Branch
        git config --local core.filemode false

        if ($GitUserName) {
            git config --local user.name $GitUserName
        } elseif (-not (git config user.name)) {
            $enteredName = Read-Host "Git user.name is not set. Enter your name"
            git config --local user.name $enteredName
        }

        if ($GitUserEmail) {
            git config --local user.email $GitUserEmail
        } elseif (-not (git config user.email)) {
            $enteredEmail = Read-Host "Git user.email is not set. Enter your email"
            git config --local user.email $enteredEmail
        }
    }

    # 5. Stage all files (respecting .gitignore)
    Invoke-Step "Staging all project files" {
        git add -A
        Write-Host "--- Staged changes ---" -ForegroundColor DarkCyan
        git status --short
    }

    # 6. Commit staged changes (only if there is something to commit)
    $hasStaged = $false
    if (-not $DryRun) {
        git diff --cached --quiet
        $hasStaged = ($LASTEXITCODE -ne 0)
    }

    if ($DryRun -or $hasStaged) {
        Invoke-Step "Creating commit: '$CommitMessage'" {
            git commit -m $CommitMessage | Out-Host
        }
    } else {
        Write-Host "==> No new staged changes to commit." -ForegroundColor Yellow
    }

    # 7. Create/connect remote and push
    $hasOrigin = $false
    if (-not $DryRun) {
        $existingOrigin = git remote get-url origin 2>$null
        $hasOrigin = -not [string]::IsNullOrWhiteSpace($existingOrigin)
    }

    if ($RemoteUrl) {
        Invoke-Step "Configuring origin remote to $RemoteUrl" {
            if ($hasOrigin) {
                git remote set-url origin $RemoteUrl
            } else {
                git remote add origin $RemoteUrl
            }
        }
        Invoke-Step "Pushing branch '$Branch' to origin" {
            git push -u origin $Branch | Out-Host
        }
    } elseif ($hasOrigin) {
        Invoke-Step "Pushing branch '$Branch' to existing origin" {
            git push -u origin $Branch | Out-Host
        }
    } elseif (Get-Command gh -ErrorAction SilentlyContinue) {
        $ghAuthed = $false
        gh auth status 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $ghAuthed = $true
        }

        if ($ghAuthed) {
            Invoke-Step "Creating GitHub repo '$RepoName' ($Visibility) and pushing" {
                gh repo create $RepoName "--$Visibility" --description $Description --source . --remote origin --push | Out-Host
            }

            if ($Topics.Count -gt 0) {
                Invoke-Step "Setting GitHub repository topics" {
                    $topicArgs = @()
                    foreach ($t in $Topics) {
                        $topicArgs += @("--add-topic", $t)
                    }
                    gh repo edit $RepoName @topicArgs | Out-Host
                }
            }
        } else {
            Write-Host "`nGitHub CLI (gh) is installed but not logged in." -ForegroundColor Yellow
            Write-Host "Run 'gh auth login' and re-run this script, or add your remote manually:" -ForegroundColor Yellow
            Write-Host "  git remote add origin https://github.com/<YOUR-USERNAME>/$RepoName.git"
            Write-Host "  git push -u origin $Branch"
        }
    } else {
        Write-Host "`nLocal commit is ready, and GitHub CLI (gh) was not found." -ForegroundColor Yellow
        Write-Host "Create a new empty repo named '$RepoName' on GitHub, then run:" -ForegroundColor Yellow
        Write-Host "  git remote add origin https://github.com/<YOUR-USERNAME>/$RepoName.git"
        Write-Host "  git push -u origin $Branch"
    }

    Write-Host "`nDone! Repository '$RepoName' is ready." -ForegroundColor Green
}
finally {
    Pop-Location
}
