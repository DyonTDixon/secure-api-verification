$ErrorActionPreference = "Stop"

Push-Location $PSScriptRoot
try {
    if (Test-Path ".\.venv\Scripts\python.exe") {
        $Python = ".\.venv\Scripts\python.exe"
    } else {
        $Python = "python"
    }

    function Invoke-Step {
        param(
            [string]$Label,
            [string[]]$Arguments
        )

        Write-Host "`n=== $Label ===" -ForegroundColor Cyan
        & $Python @Arguments
        $stepExitCode = $LASTEXITCODE
        if ($stepExitCode -ne 0) {
            Write-Host "`nFAILED: $Label (exit code $stepExitCode)" -ForegroundColor Red
            exit $stepExitCode
        }
    }

    Invoke-Step "[1/3] Running pytest adversarial & boundary suite" @("-m", "pytest", "-v")
    Invoke-Step "[2/3] Running Bandit static security scan" @("-m", "bandit", "-r", "app/")
    Invoke-Step "[3/3] Running Flake8 code-quality check" @("-m", "flake8", "app/", "tests/")

    Write-Host "`nALL VERIFICATION CHECKS PASSED." -ForegroundColor Green
} finally {
    Pop-Location
}

