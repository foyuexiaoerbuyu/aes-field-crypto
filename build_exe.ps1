# 打包成单文件 exe（无需装 Python 即可运行）
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

python -m pip install pyinstaller --quiet
python -m PyInstaller `
    --noconfirm --clean --onefile --windowed `
    --name "字段加密工作台" `
    --hidden-import cryptography `
    --hidden-import pymysql `
    --collect-submodules cryptography `
    run_gui.py

Write-Host ""
Write-Host "打包完成：dist\字段加密工作台.exe"
Write-Host "注意：exe 不包含密钥，使用者需要自带密钥文件或环境变量。"
