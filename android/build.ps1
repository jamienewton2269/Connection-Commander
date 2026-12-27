param([string]$Sdk=(Join-Path $env:LOCALAPPDATA 'Android\Sdk'),[string]$Keystore,[string]$PasswordFile,[string]$KeyAlias='commander')
$ErrorActionPreference='Stop'
if(-not $Keystore -or -not $PasswordFile){throw 'Specify signing keystore and password file'}
$Root=$PSScriptRoot; $Tools=Join-Path $Sdk 'build-tools\35.0.0'; $Jar=Join-Path $Sdk 'platforms\android-35\android.jar'; $Out=Join-Path $Root 'out'
if(Test-Path $Out){throw 'Clean or choose fresh checkout: android/out already exists'}
New-Item -ItemType Directory -Path $Out,(Join-Path $Out 'classes'),(Join-Path $Out 'dex'),(Join-Path $Out 'checks') | Out-Null
function Run([string]$Exe,[string[]]$Arguments){ & $Exe @Arguments; if($LASTEXITCODE -ne 0){throw "Tool failed: $Exe"}}
Run (Join-Path $Tools 'aapt2.exe') @('compile','--dir',(Join-Path $Root 'res'),'-o',(Join-Path $Out 'resources.zip'))
Run (Join-Path $Tools 'aapt2.exe') @('link','-o',(Join-Path $Out 'base.apk'),'--manifest',(Join-Path $Root 'AndroidManifest.xml'),'-I',$Jar,'--min-sdk-version','26','--target-sdk-version','35',(Join-Path $Out 'resources.zip'))
$Src=@(Get-ChildItem (Join-Path $Root 'src') -Recurse -Filter '*.java' | ForEach-Object FullName)
Run 'javac.exe' (@('-encoding','UTF-8','-source','8','-target','8','-classpath',$Jar,'-d',(Join-Path $Out 'classes'))+$Src)
$Tests=@(Get-ChildItem (Join-Path $Root 'tests') -Recurse -Filter '*.java' | ForEach-Object FullName)
Run 'javac.exe' (@('-encoding','UTF-8','-source','8','-target','8','-classpath',((Join-Path $Out 'classes')+';'+$Jar),'-d',(Join-Path $Out 'checks'))+$Tests)
Run 'java.exe' @('-classpath',((Join-Path $Out 'checks')+';'+(Join-Path $Out 'classes')+';'+$Jar),'org.jnsystems.commander.RouteChecks')
$Classes=@(Get-ChildItem (Join-Path $Out 'classes') -Recurse -Filter '*.class' | ForEach-Object FullName)
Run (Join-Path $Tools 'd8.bat') (@('--min-api','26','--lib',$Jar,'--output',(Join-Path $Out 'dex'))+$Classes)
Run 'jar.exe' @('uf',(Join-Path $Out 'base.apk'),'-C',(Join-Path $Out 'dex'),'classes.dex')
Run (Join-Path $Tools 'zipalign.exe') @('-f','4',(Join-Path $Out 'base.apk'),(Join-Path $Out 'aligned.apk'))
Run (Join-Path $Tools 'apksigner.bat') @('sign','--ks',$Keystore,'--ks-key-alias',$KeyAlias,'--ks-pass',('file:'+$PasswordFile),'--key-pass',('file:'+$PasswordFile),'--out',(Join-Path $Out 'ConnectionCommander.apk'),(Join-Path $Out 'aligned.apk'))
Run (Join-Path $Tools 'apksigner.bat') @('verify','--verbose','--print-certs',(Join-Path $Out 'ConnectionCommander.apk'))
Get-FileHash (Join-Path $Out 'ConnectionCommander.apk') -Algorithm SHA256
