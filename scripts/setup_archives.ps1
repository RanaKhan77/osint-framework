$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
& (Join-Path $projectRoot '.venv\Scripts\python.exe') -m venv (Join-Path $projectRoot '.tools\wacz')
if ($LASTEXITCODE -ne 0) { throw 'Archive tool environment creation failed' }
& (Join-Path $projectRoot '.venv\Scripts\python.exe') (Join-Path $PSScriptRoot 'build_archive_dependency.py')
if ($LASTEXITCODE -ne 0) { throw 'Reviewed archive dependency rebuild failed' }
& (Join-Path $projectRoot '.tools\wacz\Scripts\python.exe') -m pip install --upgrade 'pip==26.2.1'
if ($LASTEXITCODE -ne 0) { throw 'Archive installer upgrade failed' }
& (Join-Path $projectRoot '.tools\wacz\Scripts\python.exe') -m pip install --force-reinstall (Join-Path $projectRoot '.tools\archive-wheel\cdxj_indexer-1.4.6-py2.py3-none-any.whl') 'idna==3.19'
if ($LASTEXITCODE -ne 0) { throw 'Archive dependency installation failed' }
& (Join-Path $projectRoot '.tools\wacz\Scripts\python.exe') -m pip install 'wacz==0.6.0'
if ($LASTEXITCODE -ne 0) { throw 'Archive tool installation failed' }
& (Join-Path $projectRoot '.tools\wacz\Scripts\python.exe') -m pip check
if ($LASTEXITCODE -ne 0) { throw 'Archive dependency compatibility check failed' }
Write-Output 'Webrecorder packaging installed separately from the application dependency set.'
