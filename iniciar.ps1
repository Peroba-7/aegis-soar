# Sobe o Aegis SOAR e copia uma chave de acesso nova (carap, analyst) para a area de transferencia.
# Uso: powershell -ExecutionPolicy Bypass -File .\iniciar.ps1
Set-Location $PSScriptRoot
& .\.venv\Scripts\Activate.ps1

python -m src.cli revogar carap | Out-Null
$linha = python -m src.cli criar carap analyst | Select-String "aegis_"
if (-not $linha) { Write-Host "Falha ao criar a chave." -ForegroundColor Red; exit 1 }
Set-Clipboard $linha.ToString().Trim()

Write-Host ""
Write-Host "Chave nova copiada. No navegador, cole com Ctrl+V e clique em Entrar." -ForegroundColor Green
Write-Host "Endereco: http://127.0.0.1:8090" -ForegroundColor Green
Write-Host "NAO aperte Ctrl+C neste terminal: isso desliga o servidor." -ForegroundColor Yellow
Write-Host ""

Start-Process "http://127.0.0.1:8090"
python -m uvicorn src.api.main:app --host 0.0.0.0 --port 8090
