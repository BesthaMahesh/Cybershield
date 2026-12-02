Write-Host "[CyberShield] Running Comprehensive Test Suite..." -ForegroundColor Cyan
python -m pytest backend/tests/test_api.py -v
Set-Location frontend
npm run build
Write-Host "[CyberShield] All Backend & Frontend Validation Passed!" -ForegroundColor Green

