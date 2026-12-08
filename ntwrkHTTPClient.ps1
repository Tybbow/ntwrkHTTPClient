#### ntwrkperf - Client HTTP/HTTPS instrumenté (TCPClient + SslStream) ####
####  Version 5.0 by Tony Iskow  ####

#region Paramètres
[CmdletBinding()]
Param(
    [Parameter(Mandatory=$false,
    HelpMessage="polling (secondes)")]
    [int]$polling = 300,

    [Parameter(Mandatory=$false,
    HelpMessage="name")]
    [string]$name = $env:COMPUTERNAME,

    [Parameter(Mandatory=$false,
    HelpMessage="proxy")]
    [string]$proxy = "http://127.0.0.1:3128"
)

$ScriptDirectory = $PSScriptRoot
$scriptName = "ntwrkperf"

# Valeurs par défaut (surchargées par config.ini)
[int]$timeout = 30000
[int]$maxRedirect = 5
[string]$saveResponse = "all"
[string]$defaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:99.0) Gecko/20100101 Firefox/99.0"
[System.Security.Authentication.SslProtocols]$sslProtocols = [System.Security.Authentication.SslProtocols]::Tls12
[string]$proxyAuth = $null

# Lecture d'un fichier .ini : @{ section = @{ clé = valeur } }
# Les lignes commençant par ; ou # sont ignorées.
function Parse-IniFile
{
  [CmdletBinding()]
  Param
  (
    [Parameter(mandatory=$true,ValueFromPipeline=$true)]
    [Alias("Fichier")]
    [string]$fic
  )

  Process
  {
    $ini = @{}
    $section = "global"
    $ini[$section] = @{}
    switch -regex -file $fic
    {
      "^\s*[;#]" { continue }
      "^\[(.+)\]\s*$"
      {
        $section = $matches[1].Trim()
        $ini[$section] = @{}
      }
      "^\s*([^=]+?)\s*=\s*(.*?)\s*$"
      {
        $ini[$section][$matches[1]] = $matches[2]
      }
    }
    return $ini
  }
}

# Valeur d'une clé du .ini ($null si la section ou la clé n'existe pas)
function iniValue($ini, $section, $key)
{
    if($ini.ContainsKey($section))
    {
        return $ini[$section][$key]
    }
    return $null
}

# Déchiffre un mot de passe chiffré avec ConvertFrom-SecureString (DPAPI : même compte, même machine)
function decryptPassword($password)
{
    $passwordSS = ConvertTo-SecureString -String $password -ErrorAction Stop
    $passwordBSTR = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($passwordSS)
    $passwordPlainText = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($passwordBSTR)
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordBSTR)
    return $passwordPlainText
}

# config.ini : priorité paramètre en ligne de commande > config.ini > défaut du script.
$configPath = Join-Path $ScriptDirectory "config.ini"
if(Test-Path -Path $configPath)
{
    try
    {
        $ini = Parse-IniFile $configPath
        if(!$PSBoundParameters.ContainsKey('polling') -and (iniValue $ini "general" "polling")) {$polling = [int](iniValue $ini "general" "polling")}
        if(!$PSBoundParameters.ContainsKey('name') -and (iniValue $ini "general" "name")) {$name = iniValue $ini "general" "name"}
        # proxy vide dans config.ini = connexion directe
        if(!$PSBoundParameters.ContainsKey('proxy') -and $null -ne (iniValue $ini "network" "proxy")) {$proxy = iniValue $ini "network" "proxy"}
        if(iniValue $ini "network" "timeout") {$timeout = [int](iniValue $ini "network" "timeout")}
        if(iniValue $ini "network" "tls") {$sslProtocols = [System.Security.Authentication.SslProtocols](iniValue $ini "network" "tls")}
        if(iniValue $ini "network" "maxRedirect") {$maxRedirect = [int](iniValue $ini "network" "maxRedirect")}
        if(iniValue $ini "network" "useragent") {$defaultUserAgent = iniValue $ini "network" "useragent"}
        if(iniValue $ini "result" "saveResponse") {$saveResponse = iniValue $ini "result" "saveResponse"}
        $proxyUser = iniValue $ini "network" "proxyUser"
        $proxyPassword = iniValue $ini "network" "proxyPassword"
    }
    catch
    {
        Write-Host "ERROR -2 : config.ini invalide ($configPath) : $($_.Exception.Message)"
        exit (0XDEAD)
    }

    # Authentification proxy (Basic)
    if($proxyUser)
    {
        try
        {
            $proxyPasswordPlainText = decryptPassword $proxyPassword
        }
        catch
        {
            Write-Host "ERRNO : 13 - Problème déchiffrement mot de passe proxy"
            exit 0xDEAD
        }
        $proxyAuth = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes("$($proxyUser):$($proxyPasswordPlainText)"))
        $proxyPasswordPlainText = $null
    }
}

if($polling -le 0)
{
    Write-Host "ERROR -3 : polling doit être supérieur à 0"
    exit (0XDEAD)
}

Write-Host "    _   _________       ______  __ __ ____  __________  ______"
Write-Host "   / | / /_  __/ |     / / __ \/ //_// __ \/ ____/ __ \/ ____/"
Write-Host "  /  |/ / / /  | | /| / / /_/ / ,<  / /_/ / __/ / /_/ / /_"
Write-Host " / /|  / / /   | |/ |/ / _, _/ /| |/ ____/ /___/ _, _/ __/"
Write-Host "/_/ |_/  /_/   |__/|__/_/ |_/_/ |_/_/   /_____/_/ |_/_/ `n"
Write-Host "Invoke-NetworkWeb @Tony Iskow Version 5.0 du 08/12/2026`n"
#endregion

#region Journalisation
function New-Log($string)
{
    $StartExecutionDay = get-date -UFormat %d-%m-%Y
    $Path = Join-Path (Join-Path $ScriptDirectory "$($scriptName)_log") "log_$($StartExecutionDay).txt"
    If (!(Test-Path $Path)) {New-Item -Path $Path -Force | Out-Null}
    $date = get-date -UFormat %Y-%m-%d_%H-%M-%S
    $string = $date + " " + $string
    Add-Content -Path $Path -Value $string
}
#endregion

#region Connect
function connectSyn
{
        [CmdletBinding()]
        Param(

            [Parameter(Mandatory=$true,
            HelpMessage="Hostname or IPAdresse")]
            [string]$serverName,

            [Parameter(Mandatory=$true,
            HelpMessage="port")]
            [int]$port,

            [Parameter(Mandatory=$false,
            HelpMessage="stateObject")]
            $stateObject
        )

    $sw = [Diagnostics.StopWatch]::StartNew()
    [System.Net.Sockets.TcpClient]$stateObject.socket = new-object System.Net.Sockets.TcpClient($serverName, $port)
    [int]$stateObject.connectTime = $sw.ElapsedMilliseconds

    $stateObject.socket.ReceiveTimeout = $timeout
    $stateObject.socket.SendTimeout = $timeout

    $sw.Stop()
    $sw = $null

    return $stateObject
}
#endregion

#region Fermeture du Socket
function closeSocket
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$false,
        HelpMessage="closeSocket")]
        [bool]$close = $true,

        [Parameter(Mandatory=$true,
        HelpMessage="stateObject")]
        $stateObject
    )

    if($close)
    {
        if($stateObject.sslStream)
        {
            $stateObject.sslStream.Close()
            $stateObject.sslStream.Dispose()
        }
        if($stateObject.socket)
        {
            $stateObject.socket.Close()
            $stateObject.socket.Dispose()
        }

    }
    return $stateObject
}
#endregion

#region SSL
function sslAuthenticate
{
    [CmdletBinding()]
    Param(

            [Parameter(Mandatory=$true,
            HelpMessage="Hostname or IPAdresse")]
            [string]$serverName,

            [Parameter(Mandatory=$false,
            HelpMessage="stateObject")]
            $stateObject
        )

    [System.Net.Sockets.NetworkStream]$stream = $stateObject.socket.GetStream()
    $stream.WriteTimeout = $timeout
    $stream.ReadTimeout = $timeout

    [System.Net.Security.SslStream]$stateObject.sslStream = New-Object System.Net.Security.SslStream($stream, $true, [System.Net.Security.RemoteCertificateValidationCallback]{$true})
    $stateObject.sslStream.ReadTimeout = $timeout
    $stateObject.sslStream.WriteTimeout = $timeout
    $ccCol = New-Object System.Security.Cryptography.X509Certificates.X509CertificateCollection

    $sw = [Diagnostics.StopWatch]::StartNew()
    $stateObject.sslStream.AuthenticateAsClient($serverName,$ccCol,$sslProtocols,$false)
    [int]$stateObject.sslTime = $sw.ElapsedMilliseconds

    $sw.Stop()
    $sw = $null
    return $stateObject
}
#endregion

#region HTTP
function HTTP
{
    [CmdletBinding()]
    Param(
            [Parameter(Mandatory=$true,
            HelpMessage="request")]
            [string]$request,

            [Parameter(Mandatory=$false,
            HelpMessage="stateObject")]
            $stateObject
        )

    $encodingUTF8 = New-Object System.Text.UTF8Encoding
    $buffer = New-Object System.Byte[] 65536
    $rawBytes = New-Object System.IO.MemoryStream
    [int]$i = -1
    [int]$read = -1
    [int]$decalage = -1
    [int]$pagesize = 0
    [int]$Length = 0
    [bool]$isChunked = $false
    [string]$responseFromServer = ""

    $stream = $stateObject.socket.GetStream()
    $streamWriter = New-Object System.IO.StreamWriter($stream)
    $stream.WriteTimeout = $timeout
    $stream.ReadTimeout = $timeout

    $streamWriter.Write($request)
    $streamWriter.Flush()

    $sw = [Diagnostics.StopWatch]::StartNew()
    while($decalage -lt $Length -and $read -ne 0)
    {
        [int]$read = $stream.Read($buffer, 0, $buffer.Length)
        if ($i -eq -1)
        {
            # Relevé dès le retour du premier Read, avant tout traitement PowerShell
            [int]$stateObject.firstByte = $sw.ElapsedMilliseconds;
            $sw.Restart();
        }
        $pagesize += $read
        if($read -eq 0){break}   # connexion fermée par le serveur
        $rawBytes.Write($buffer, 0, $read)
        if ($i -le 0)
        {
            # Phase en-têtes : seule cette partie est décodée en texte (le corps reste dans $rawBytes)
            $responseFromServer += $encodingUTF8.GetString($buffer, 0, $read)
            $isContent = isfindHeader $responseFromServer
            if($isContent -eq $false){$i = -1}
            else {$Length = findContentLength $responseFromServer; $decalage = beginBuffer $rawBytes; $isChunked = isChunked $responseFromServer}
            $read = -1
        }
        $i++
        if($read -ge 0){$decalage += $read}
        if($isChunked -and (isChunkComplete $rawBytes)){break}
    }
    [int]$stateObject.lastByte = $sw.ElapsedMilliseconds
    [int]$stateObject.pagesize = $pagesize

    [int]$stateObject.contentLength = if($isChunked){-1}else{$Length}   # -1 : chunked, pas de Content-Length annoncé
    [int]$stateObject.downloadLength = $decalage
    [int]$stateObject.responseCode = $responseFromServer.Substring(9, 3)
    [int]$stateObject.total = $stateObject.connectTime + $stateObject.sslTime + $stateObject.firstByte + $stateObject.lastByte
    $stateObject.responseFromServer = convertResponse $rawBytes.ToArray()

    if($stateObject.downloadLength -gt 0 -and $stateObject.lastByte -gt 0)
    { [int]$stateObject.debitMoyen = ($stateObject.downloadLength / $stateObject.lastByte * 1000) }
    else
    { [int]$stateObject.debitMoyen = 0 }

    $sw.Stop()
    $sw = $null

    return $stateObject
}
#endregion

#region HTTPS
function HTTPS
{
    [CmdletBinding()]
    Param(
            [Parameter(Mandatory=$false,
            HelpMessage="request")]
            [string]$request = $null,

            [Parameter(Mandatory=$false,
            HelpMessage="requestBytes")]
            [byte[]]$requestBytes = $null,

            [Parameter(Mandatory=$false,
            HelpMessage="stateObject")]
            $stateObject
        )

    $encodingUTF8 = New-Object System.Text.UTF8Encoding
    $buffer = New-Object System.Byte[] 65536
    $rawBytes = New-Object System.IO.MemoryStream
    [int]$i = -1
    [int]$read = -1
    [int]$decalage = -1
    [int]$pagesize = 0
    [int]$Length = 0
    [bool]$isChunked = $false
    [string]$responseFromServer = ""

    if($request)
    {
        $encodeBytes = $encodingUTF8.GetBytes($request)
        $stateObject.sslStream.Write($encodeBytes)
    }
    else
    {
        $stateObject.sslStream.Write($requestBytes)
    }
    $stateObject.sslStream.Flush()

    $sw = [Diagnostics.StopWatch]::StartNew()
    while($decalage -lt $Length -and $read -ne 0)
    {
        [int]$read = $stateObject.sslStream.Read($buffer, 0, $buffer.Length)
        if ($i -eq -1)
        {
            # Relevé dès le retour du premier Read, avant tout traitement PowerShell
            [int]$stateObject.firstByte = $sw.ElapsedMilliseconds;
            $sw.Restart();
        }
        $pagesize += $read
        if($read -eq 0){break}   # connexion fermée par le serveur
        $rawBytes.Write($buffer, 0, $read)
        if ($i -le 0)
        {
            # Phase en-têtes : seule cette partie est décodée en texte (le corps reste dans $rawBytes)
            $responseFromServer += $encodingUTF8.GetString($buffer, 0, $read)
            $isContent = isfindHeader $responseFromServer
            if($isContent -eq $false){$i = -1}
            else {$Length = findContentLength $responseFromServer; $decalage = beginBuffer $rawBytes; $isChunked = isChunked $responseFromServer}
            $read = -1
        }
        $i++
        if($read -ge 0){$decalage += $read}
        if($isChunked -and (isChunkComplete $rawBytes)){break}
    }
    [int]$stateObject.lastByte = $sw.ElapsedMilliseconds
    [int]$stateObject.pagesize = $pagesize

    [int]$stateObject.contentLength = if($isChunked){-1}else{$Length}   # -1 : chunked, pas de Content-Length annoncé
    [int]$stateObject.downloadLength = $decalage
    [int]$stateObject.responseCode = $responseFromServer.Substring(9, 3)
    [int]$stateObject.total = $stateObject.connectTime + $stateObject.sslTime + $stateObject.firstByte + $stateObject.lastByte
    $stateObject.responseFromServer = convertResponse $rawBytes.ToArray()

    if($stateObject.downloadLength -gt 0 -and $stateObject.lastByte -gt 0)
    { [int]$stateObject.debitMoyen = ($stateObject.downloadLength / $stateObject.lastByte * 1000) }
    else
    { [int]$stateObject.debitMoyen = 0 }

    $sw.Stop()
    $sw = $null

    return $stateObject
}
#endregion

#region Fonctions communes (parsing réponse)
function isfindHeader($responseFromServer)
{
    if ($responseFromServer.Contains("`r`n`r`n"))
    {
        return $true
    }
    return $false
}

# Nombre d'octets du corps déjà reçus (calculé sur les octets, pas sur le texte décodé)
function beginBuffer([System.IO.MemoryStream]$rawBytes)
{
    $latin1 = [System.Text.Encoding]::GetEncoding("iso-8859-1")   # 1 octet = 1 caractère
    $raw = $latin1.GetString($rawBytes.GetBuffer(), 0, [int]$rawBytes.Length)
    [int]$decalage = -1
    if ($raw.Contains("`r`n`r`n"))
    {
        [int]$indexOf = $raw.IndexOf("`r`n`r`n")
        $decalage = $raw.Length - $indexOf - 4
    }
    return $decalage
}

# En-têtes de la réponse (tout ce qui précède la ligne vide)
function findHeaders($responseFromServer)
{
    [int]$indexOf = $responseFromServer.IndexOf("`r`n`r`n")
    if ($indexOf -lt 0)
    {
        return $responseFromServer
    }
    return $responseFromServer.Substring(0, $indexOf)
}

function isChunked($responseFromServer)
{
    if ((findHeaders $responseFromServer) -match '(?im)^Transfer-Encoding:.*chunked')
    {
        return $true
    }
    return $false
}

function findContentLength($responseFromServer)
{
    [int]$Length = 0
    $headers = findHeaders $responseFromServer
    if ($headers -match '(?im)^Transfer-Encoding:.*chunked')
    {
        # Taille inconnue : la fin de lecture est détectée par isChunkComplete
        $Length = [int]::MaxValue
    }
    elseif ($headers -match '(?im)^Content-Length:\s*(\d+)')
    {
        $Length = $Matches[1]
    }
    return $Length
}

# Vrai quand le bloc final d'une réponse chunked ("0" + ligne vide) est arrivé
function isChunkComplete([System.IO.MemoryStream]$rawBytes)
{
    $end = [byte[]](13, 10, 48, 13, 10, 13, 10)   # `r`n0`r`n`r`n
    if ($rawBytes.Length -lt $end.Length)
    {
        return $false
    }
    $buffer = $rawBytes.GetBuffer()
    [int]$start = $rawBytes.Length - $end.Length
    for ($k = 0; $k -lt $end.Length; $k++)
    {
        if ($buffer[$start + $k] -ne $end[$k])
        {
            return $false
        }
    }
    return $true
}

# Reconstruit la réponse (en-têtes + corps) à partir des octets reçus.
# En chunked, retire les marqueurs de blocs (taille hexa + CRLF, bloc final "0") du corps.
# Le décodage se fait sur les octets : les tailles de blocs sont en octets, pas en caractères.
function convertResponse([byte[]]$bytes)
{
    $utf8 = New-Object System.Text.UTF8Encoding
    $latin1 = [System.Text.Encoding]::GetEncoding("iso-8859-1")   # 1 octet = 1 caractère
    $raw = $latin1.GetString($bytes)

    $idx = $raw.IndexOf("`r`n`r`n")
    if ($idx -lt 0)
    {
        return $utf8.GetString($bytes)
    }
    $headers = $raw.Substring(0, $idx)

    # Corps : retrait des marqueurs de blocs si chunked, sinon octets tels quels
    if ($headers -match '(?im)^Transfer-Encoding:.*chunked')
    {
        $bodyStream = New-Object System.IO.MemoryStream
        [int]$pos = $idx + 4
        [int]$size = 0
        while ($pos -lt $bytes.Length)
        {
            $eol = $raw.IndexOf("`r`n", $pos)
            if ($eol -lt 0) {break}
            $sizeText = $raw.Substring($pos, $eol - $pos).Split(';')[0].Trim()
            if (![int]::TryParse($sizeText, [System.Globalization.NumberStyles]::HexNumber, $null, [ref]$size)) {break}
            if ($size -eq 0) {break}
            $pos = $eol + 2
            $len = [Math]::Min($size, $bytes.Length - $pos)
            $bodyStream.Write($bytes, $pos, $len)
            $pos += $size + 2
        }
        $bodyBytes = $bodyStream.ToArray()
    }
    else
    {
        $bodyBytes = New-Object System.Byte[] ($bytes.Length - $idx - 4)
        [System.Array]::Copy($bytes, $idx + 4, $bodyBytes, 0, $bodyBytes.Length)
    }

    # Décompression gzip (Content-Encoding: gzip)
    if ($bodyBytes.Length -gt 0 -and $headers -match '(?im)^Content-Encoding:.*gzip')
    {
        $bodyBytes = expandGzip $bodyBytes
    }

    return $utf8.GetString($bytes, 0, $idx) + "`r`n`r`n" + $utf8.GetString($bodyBytes)
}

# Décompresse un flux gzip. Si le flux est tronqué/invalide, renvoie ce qui a pu être
# décompressé (les octets d'origine si le flux est rejeté dès le départ).
function expandGzip([byte[]]$compressed)
{
    $output = New-Object System.IO.MemoryStream
    try
    {
        $inStream = New-Object System.IO.MemoryStream(,$compressed)
        $gzip = New-Object System.IO.Compression.GZipStream($inStream, [System.IO.Compression.CompressionMode]::Decompress)
        $buf = New-Object System.Byte[] 8192
        while (($n = $gzip.Read($buf, 0, $buf.Length)) -gt 0)
        {
            $output.Write($buf, 0, $n)
        }
        $gzip.Dispose()
    }
    catch
    {
        if ($output.Length -eq 0) {return $compressed}
    }
    return $output.ToArray()
}

function findLocation($responseFromServer)
{
    if ($responseFromServer -match '(?im)^Location:\s*(\S+)')
    {
        return ($Matches[1] -replace '^https?://[^/]+', '')
    }
    return $null
}

# URL complète de la redirection (en-tête Location), résolue par rapport à l'URL demandée
# (Location absolue ou relative). Renvoie un [System.Uri] ou $null.
function findRedirect($responseFromServer, [bool]$ssl, $serverName, [int]$port, $uri)
{
    if ((findHeaders $responseFromServer) -match '(?im)^Location:\s*(\S+)')
    {
        $scheme = if($ssl){"https"}else{"http"}
        $baseUri = New-Object System.Uri("$($scheme)://$($serverName):$($port)$($uri)")
        return (New-Object System.Uri($baseUri, $Matches[1]))
    }
    return $null
}

#endregion

#region Fonctions communes (parsing requête)
# Ligne de requête : "METHOD URI HTTP/1.1"
function findMethod($content)
{
    return (($content -split "`r`n")[0] -split " ")[0]
}

function findUriVariable($content)
{
    return (($content -split "`r`n")[0] -split " ")[1]
}

function findUri($content)
{
    $uri = findUriVariable $content
    if ($uri -match "\?")
    {
        $uri = $uri.Substring(0, $uri.IndexOf('?'))
    }
    return $uri
}

# Nom du premier paramètre de la query string ("null" s'il n'y en a pas)
function findVariable($content)
{
    if ((findUriVariable $content) -match '\?([^=&\s]+)')
    {
        return $Matches[1]
    }
    return "null"
}
#endregion

#region Proxy
function decodeProxy($proxy)
{
    $checkProxy = [System.Uri]$proxy
    if ($checkProxy.IsAbsoluteUri)
    {
        return $checkProxy
    }

    Write-Host "[Proxy Error]" -NoNewline -ForegroundColor DarkRed; Write-Host " URI incomplète : 'http://adresseip:port/' <= $($proxy)"
    return $null
}

# Ouvre le tunnel HTTPS (CONNECT) sur une connexion au proxy qui vient d'être établie.
# Utilisé quand la connexion est (re)créée pour une requête HTTPS, par exemple lors d'un retry.
function proxyTunnel
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$true,
        HelpMessage="Hostname or IPAdresse")]
        [string]$serverName,

        [Parameter(Mandatory=$true,
        HelpMessage="port")]
        [int]$port,

        [Parameter(Mandatory=$false,
        HelpMessage="proxyAuth")]
        [string]$proxyAuth = $null,

        [Parameter(Mandatory=$true,
        HelpMessage="stateObject")]
        $stateObject
    )

    $requestConnect = Invoke-RequestWeb -serverName "$($serverName):$($port)" -method "CONNECT" -uri "$($serverName):$($port)" -keepalive $true -proxyAuth $proxyAuth
    $tunnel = initStateObject $stateObject
    $tunnel = HTTP $requestConnect $tunnel
    # Le temps d'établissement du tunnel est compté dans le temps de connexion
    $stateObject.connectTime = $stateObject.connectTime + $tunnel.firstByte + $tunnel.lastByte
    return $stateObject
}
#endregion

#region Orchestrateur + Retry
function Invoke-NetworkWeb
{
        [CmdletBinding()]
        Param(

            [Parameter(Mandatory=$true,
            HelpMessage="Hostname or IPAdresse")]
            [string]$serverName,

            [Parameter(Mandatory=$true,
            HelpMessage="port")]
            [int]$port,

            [Parameter(Mandatory=$false,
            HelpMessage="proxy")]
            [string]$proxy = $null,

            [Parameter(Mandatory=$false,
            HelpMessage="text")]
            [string]$request = $null,

            [Parameter(Mandatory=$false,
            HelpMessage="requestBytes")]
            [byte[]]$requestBytes,

            [Parameter(Mandatory=$false,
            HelpMessage="ssl")]
            [bool]$ssl = $false,

            [Parameter(Mandatory=$false,
            HelpMessage="stateObject")]
            $stateObject,

            [Parameter(Mandatory=$false,
            HelpMessage="proxyAuth")]
            [string]$proxyAuth = $null,

            [Parameter(Mandatory=$false,
            HelpMessage="retry")]
            [int]$retry = 0
        )

    # Requête sous forme texte (quelle que soit sa forme d'origine) pour analyse
    $requestText = if($request){$request}else{[System.Text.Encoding]::UTF8.GetString($requestBytes)}

    [System.Uri]$checkProxy = if($proxy.Length -gt 0) {decodeProxy $proxy}
    [bool]$close = $false
    if($requestText.Contains("Connection: close"))
    {
        $close = $true
    }

    $stateObject.serverName = $serverName
    $stateObject.port = $port
    $stateObject.method = findMethod $requestText
    $stateObject.uri = findUri $requestText
    $stateObject.urivariable = findUriVariable $requestText
    $stateObject.variable = findvariable $requestText
    $stateObject.retry = $retry

    # HTTPS si demandé, ou port 443 (sauf le CONNECT, qui part toujours en clair vers le proxy)
    [bool]$isSsl = ($ssl -or ($port -eq 443 -and $stateObject.method -ne "CONNECT"))

    $stateObject.startDateHours = get-date -Format "dd/MM/yyyy HH:00:00"
    $stateObject.startDateFiveMinutes = datePolling
    $stateObject.startDateMinutes = get-date -Format "dd/MM/yyyy HH:mm:00"
    $stateObject.startDateSeconds = get-date -Format "dd/MM/yyyy HH:mm:ss"
    $stateObject.startDate = get-date -Format "dd/MM/yyyy HH:mm:ss.fff"

    try
    {
        if (!$stateObject.socket.Connected)
        {
            if($checkProxy.IsAbsoluteUri)
            {
                $stateObject = connectSyn $checkProxy.IdnHost $checkProxy.Port $stateObject
                if($isSsl)
                {
                    # Nouvelle connexion au proxy pour du HTTPS (ex : retry) : il faut recréer le tunnel
                    $stateObject = proxyTunnel $serverName $port $proxyAuth $stateObject
                }
            }
            else
            {
                $stateObject = connectSyn $serverName $port $stateObject
            }
        }
        if($stateObject.socket.Connected)
        {
            if($isSsl)
            {
                if(!$stateObject.sslStream.IsAuthenticated)
                {
                    $stateObject = sslAuthenticate $serverName $stateObject
                }
                if($request.Length -gt 0)
                {
                    $stateObject = HTTPS -request $request -stateObject $stateObject
                }
                else
                {
                    $stateObject = HTTPS -requestBytes $requestBytes -stateObject $stateObject
                }
            }
            else
            {
                $stateObject = HTTP $requestText $stateObject
            }

            $stateObject = closeSocket $close $stateObject
        }
    }
    catch
    {
        $message = ($_.Exception.Message -replace "[;`r`n]", " ").Trim()
        New-Log("[$serverName] $($_)")
        $stateObject = closeSocket $true $stateObject
        $stateObject.error = 1
        $stateObject.message = $message
        $stateObject.endDate=get-date -Format "dd/MM/yyyy HH:mm:ss.fff"
        if($retry -ge 3)
        {
            return $stateObject
        }
        else
        {
            Start-Sleep -Seconds 3
            $retry = $retry + 1
            Write-Host "[Retry]" -NoNewline -ForegroundColor Gray ; Write-Host " Nombre de retry : $($retry) - $($serverName) - $($message)"

            # Nouvelle tentative sur une connexion neuve, sans les mesures de la tentative échouée
            $retryStateObject = initStateObject
            $retryStateObject.message = $message

            $retryParams = @{
                serverName  = $serverName
                port        = $port
                proxy       = $proxy
                proxyAuth   = $proxyAuth
                ssl         = $ssl
                stateObject = $retryStateObject
                retry       = $retry
            }
            if($request) {$retryParams.request = $request}
            else {$retryParams.requestBytes = $requestBytes}
            $stateObject = Invoke-NetworkWeb @retryParams
        }
        return $stateObject
    }
    $stateObject.endDate=get-date -Format "dd/MM/yyyy HH:mm:ss.fff"
    return $stateObject
}
#endregion

#region Réimplementation protocol HTTP
function Invoke-RequestWeb
{
        [CmdletBinding()]
        Param(

            [Parameter(Mandatory=$true,
            HelpMessage="Hostname or IPAdresse")]
            [string]$serverName,

            [Parameter(Mandatory=$true,
            HelpMessage="uri")]
            [string]$uri,

            [Parameter(Mandatory=$false,
            HelpMessage="fulluri (ex : http://host/path, pour passer par un proxy)")]
            [string]$fulluri,

            [Parameter(Mandatory=$false,
            HelpMessage="method")]
            [string]$method = "GET",

            [Parameter(Mandatory=$false,
            HelpMessage="cookie")]
            [string]$cookie = $null,

            [Parameter(Mandatory=$false,
            HelpMessage="keep-alive")]
            [bool]$keepalive = $false,

            [Parameter(Mandatory=$false,
            HelpMessage="AcceptEncoding")]
            [string]$acceptEncoding = $null,

            [Parameter(Mandatory=$false,
            HelpMessage="referer")]
            [string]$referer,

            [Parameter(Mandatory=$false,
            HelpMessage="bodyPost")]
            [string]$bodyPost = $null,

            [Parameter(Mandatory=$false,
            HelpMessage="bodyPostBytes")]
            [byte[]]$bodyPostBytes = $null,

            [Parameter(Mandatory=$false,
            HelpMessage="contentlength")]
            [int]$contentlength = 0,

            [Parameter(Mandatory=$false,
            HelpMessage="accept")]
            [string]$accept = $null,

            [Parameter(Mandatory=$false,
            HelpMessage="useragent")]
            [string]$useragent = $null,

            [Parameter(Mandatory=$false,
            HelpMessage="contenttype")]
            [string]$contenttype = $null,

            [Parameter(Mandatory=$false,
            HelpMessage="secfetch")]
            [string]$secfetch = $null,

            [Parameter(Mandatory=$false,
            HelpMessage="maxage")]
            [string]$maxage = $null,

            [Parameter(Mandatory=$false,
            HelpMessage="upgradesecure")]
            [string]$upgradesecure = $null,

            [Parameter(Mandatory=$false,
            HelpMessage="authobasic")]
            [string]$authobasic = $null,

            [Parameter(Mandatory=$false,
            HelpMessage="xmlRequest")]
            [bool]$xmlRequest=$false,

            [Parameter(Mandatory=$false,
            HelpMessage="proxyAuth (Basic : base64 de user:password)")]
            [string]$proxyAuth = $null
        )

    $tmpUri = if($fulluri.Length -gt 0){$fulluri}else{$uri}

    $text = ("$method $tmpUri HTTP/1.1`r`n" +
        "Host: $serverName`r`n")
    if ($keepalive) {$text += "Connection: keep-alive`r`n"}
    else {$text += "Connection: close`r`n"}
    if ($accept.Length -gt 0) {$text += "Accept: $accept`r`n"}
    else {$text += "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8`r`n"}
    if ($useragent.Length -gt 0){$text += "User-Agent: $useragent`r`n"}
    else {$text += "User-Agent: $defaultUserAgent`r`n"}

    if($contentlength -gt 0) {$text += "Content-Length: $contentlength`r`n"}
    elseif($bodyPostBytes.Length -gt 0){$text += "Content-Length: $($bodyPostBytes.Length)`r`n"}
    elseif($bodyPost.Length -gt 0){$text += "Content-Length: $([System.Text.Encoding]::UTF8.GetByteCount($bodyPost))`r`n"}

    if ($xmlRequest){$text += "X-Requested-With: XMLHttpRequest`r`n"}
    if($contenttype) {$text += "Content-Type: $contenttype`r`n"}
    elseif($bodyPost.Length -gt 0 -or $bodyPostBytes.Length -gt 0) {$text += "Content-Type: application/x-www-form-urlencoded`r`n"}

    if($authobasic.Length -gt 0){$text += "Authorization: Basic $authobasic`r`n"}
    if($proxyAuth.Length -gt 0){$text += "Proxy-Authorization: Basic $proxyAuth`r`n"}
    if($acceptEncoding.Length -gt 0){$text += "Accept-Encoding: $acceptEncoding`r`n"}
    else {$text += "Accept-Encoding: identity`r`n"}
    $text += "Accept-Language: fr,fr-FR;q=0.8,en-US;q=0.5,en;q=0.3`r`n"
    if($referer.Length -gt 0){$text += "Referer: $referer`r`n"}
    if ($cookie.Length -gt 0) {$text += "$cookie`r`n"}

    if($maxage){$text += "Cache-Control: max-age=0`r`n"}
    if($secfetch){$text += "Sec-Fetch-Dest: document`r`nSec-Fetch-Mode: navigate`r`nSec-Fetch-Site: none`r`n"}
    if($upgradesecure){$text += "Upgrade-Insecure-Requests: 1`r`n"}

    $text += "`r`n"

    if ($bodyPost.Length -gt 0) {$text += $bodyPost}

    if($bodyPostBytes.Length -gt 0)
    {
        $encodingUTF8 = New-Object System.Text.UTF8Encoding
        $encodeBytes = $encodingUTF8.GetBytes($text)
        [System.Byte[]]$concatBytes = $encodeBytes + $bodyPostBytes
        return ,$concatBytes
    }
    return $text
}
#endregion

#region Cookie
function replaceCookie($serverName, $cookieContainer, $updcookie)
{
    foreach($cookie in $cookieContainer)
    {
        if ($cookie.name -eq $updcookie.name -and $serverName -eq $cookie.servername)
        {
            $cookie.value = $updcookie.value
            break
        }
    }
    return $cookieContainer
}

function existeCookie($serverName, $cookieContainer, $udpcookie)
{
    foreach($cookie in $cookieContainer)
    {
        if ($cookie.name -eq $udpcookie.name -and $serverName -eq $cookie.servername)
        {
            return 1
        }
    }
    return 0
}

function saveCookie($serverName, $responseFromServer, [array]$cookieContainer)
{
    $tmp = $responseFromServer -split "`r`n`r`n"
    $headers = $tmp[0] -split "`r`n"

    foreach($header in $headers)
    {
        if ($header -match "Set-Cookie")
        {
            $cookieString = $header -replace "Set-Cookie: ", ""
            $cookieTmp = $cookieString -split ';'

            $cookie = @{}
            $cookie.servername = $serverName
            $cookie.name = $cookieTmp[0].Substring(0, $cookieTmp[0].IndexOf('=')).Trim()
            $cookie.value = $cookieTmp[0].Substring($cookieTmp[0].IndexOf('=') + 1, ($cookieTmp[0].Length - $cookieTmp[0].IndexOf('=') -1)).Trim()
            if ($cookie.value -eq "") {$cookie.value = $null}
            if ($cookieContainer.Count -eq 0)
            {
                $cookieContainer += $cookie
            }
            else
            {
                $check = existeCookie $serverName $cookieContainer $cookie
                if (!$check) {$cookieContainer += $cookie}
                else {$cookieContainer = replaceCookie $serverName $cookieContainer $cookie}
            }
        }
    }
    return $cookieContainer
}

# Construit l'en-tête "Cookie: a=b; c=d" pour $serverName.
# $liste (optionnel) : ne garde que les cookies dont le nom correspond à l'un des motifs.
function createCookie($serverName, $cookieContainer, $liste = $null)
{
    $pairs = @()
    foreach($cookie in $cookieContainer)
    {
        if ($serverName -ne $cookie.servername -or $cookie.value -eq "") {continue}
        if ($liste)
        {
            $match = $false
            foreach($object in $liste) {if ($cookie.name -match $object) {$match = $true}}
            if (!$match) {continue}
        }
        $pairs += "{0}={1}" -f $cookie.name, $cookie.value
    }
    if ($pairs.Count -eq 0) {return $null}
    return "Cookie: " + ($pairs -join "; ")
}
#endregion

#region Encodage / utilitaires
function encodeBase64($content)
{
    if ($null -eq $content) {return $null}
    $Bytes = [System.Text.Encoding]::UTF8.GetBytes($content)
    $EncodedText =[Convert]::ToBase64String($Bytes)
    return $EncodedText
}

function decodeBase64($content)
{
    if ($null -eq $content) {return $null}
    $Bytes = [Convert]::FromBase64String($content)
    return [System.Text.Encoding]::UTF8.GetString($Bytes)
}

function htmlencode($text)
{
    return [System.Net.WebUtility]::UrlEncode($text)
}

function htmldecode($text)
{
    $textarray = $text -split "&#"
    $i = 1
    $tmp = $textarray[0]
    while($i -le ($textarray.Length -1))
    {
        $convert = $textarray[$i] -replace "x", ""
        $value = [Convert]::ToChar([Convert]::ToUInt32($convert, 16))
        $tmp = $tmp + $value
        $i++
    }
    return $tmp
}

# Cache-busting : timestamp unix en secondes
function getRand
{
    return [string][int64](New-TimeSpan -Start (Get-Date "01/01/1970") -End (Get-Date)).TotalSeconds
}

# Déchiffre un mot de passe ConvertFrom-SecureString (même compte/machine) puis l'URL-encode
function convertToSecureString($password)
{
    try
    {
        $passwordPlainText = htmlencode (decryptPassword $password)
        return $passwordPlainText
    }
    Catch
    {
        Write-Host "ERRNO : 13 - Problème déchiffrement mot de passe"
        exit 0xDEAD
    }
}
#endregion

#region Temps / synchronisation
# Début du créneau de polling en cours, aligné sur l'heure (polling 300 => HH:00, HH:05, HH:10 ...)
function datePolling()
{
    $now = Get-Date
    [int]$seconds = $now.Minute * 60 + $now.Second
    $slot = $now.Date.AddHours($now.Hour).AddSeconds($seconds - ($seconds % $polling))
    return $slot.ToString("dd/MM/yyyy HH:mm:ss")
}

# Secondes à attendre jusqu'au prochain multiple de $polling (+2 s), aligné sur l'heure
function getStartTime($polling = 300)
{
    $now = Get-Date
    $elapsed = ($now.Minute * 60 + $now.Second) % $polling
    return ($polling + 2 - $elapsed)
}
#endregion

#region Initialisation objet $stateObject
function initStateObject()
{

    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$false,
        HelpMessage="stateObject")]
        [Hashtable]$oldStateObject
    )

    [Hashtable]$stateObject = @{}

    if ($oldStateObject.Count -gt 0)
    {
        $stateObject.socket = $oldStateObject.socket
        $stateObject.sslStream = $oldStateObject.sslStream
    }
    else
    {
        [System.Net.Sockets.TcpClient]$stateObject.socket = $null
        [System.Net.Security.SslStream]$stateObject.sslStream = $null
    }

    [int]$stateObject.index = -1
    [int]$stateObject.port = $null
    [int]$stateObject.connectTime = $null
    [int]$stateObject.sslTime = $null
    [int]$stateObject.firstByte = $null
    [int]$stateObject.lastByte = $null
    [int]$stateObject.pagesize = $null
    [int]$stateObject.contentLength = 0
    [int]$stateObject.downloadLength = 0
    [int]$stateObject.debitMoyen = $null
    [int]$stateObject.responseCode = $null
    [int]$stateObject.total = $null
    [int]$stateObject.check = 0
    [int]$stateObject.error = 0
    [int]$stateObject.retry = 0

    $stateObject.startDate = "null"
    $stateObject.startDateHours = "null"
    $stateObject.startDateFiveMinutes = "null"
    $stateObject.startDateMinutes = "null"
    $stateObject.startDateSeconds = "null"
    $stateObject.endDate = "null"
    $stateObject.message = "null"
    $stateObject.method = "null"
    $stateObject.responseFromServer = "null"
    $stateObject.serverName = "null"
    $stateObject.uri = "null"
    $stateObject.urivariable = "null"
    $stateObject.variable = "null"

    return [Hashtable]$stateObject
}
#endregion

#region Export CSV
function finscript($responseTime, $namepdv)
{
    $StartExecutionDay = get-date -UFormat %d-%m-%Y
    $Path = Join-Path (Join-Path $ScriptDirectory $scriptName) "result_$($namepdv)_$StartExecutionDay.csv"
    If (!(Test-Path $Path))
    {
        New-Item -Path $Path -Force | Out-Null
        Add-Content -Path $Path -Encoding UTF8 -Value "dateStartHour;startDateFiveMinutes;dateStartMinute;dateStartSeconds;dateStart;dateEnd;index;serverName;port;uri;method;variable;uriVariable;responseCode;pagesize;contentLength;downloadLength;debitMoyen;connectTime;SslTime;firstByteTime;lastByteTime;timeTotal;check;error;retry;message;responseFromServer"
    }

    foreach($object in $responseTime)
    {
        $fields = @(
            $object.startDateHours, $object.startDateFiveMinutes, $object.startDateMinutes, $object.startDateSeconds,
            $object.startDate, $object.endDate, $object.index, $object.serverName, $object.port, $object.uri,
            $object.method, $object.variable, $object.uriVariable, $object.responseCode, $object.pagesize,
            $object.contentLength, $object.downloadLength, $object.debitMoyen, $object.connectTime, $object.sslTime,
            $object.firstByte, $object.lastByte, $object.total, $object.check, $object.error, $object.retry,
            $object.message, $object.responseFromServer
        )
        Add-Content -Path $Path -Encoding UTF8 -Value ($fields -join ";")
    }
}
#endregion

#region Network (scénario sur la liste des sites)
# Ajoute une mesure au résultat du passage (index, réponse en base64 selon saveResponse)
function addResult($responseTime, $stateObject)
{
    $stateObject.index = $responseTime.Count + 1
    if($saveResponse -eq "none" -or ($saveResponse -eq "error" -and $stateObject.check -eq 1))
    {
        $stateObject.responseFromServer = "null"
    }
    else
    {
        $stateObject.responseFromServer = encodeBase64 $stateObject.responseFromServer
    }
    [void]$responseTime.Add($stateObject)
}

# check = 1 si la réponse correspond à ce qui est attendu dans sites.csv (code ET contenu, quand ils sont renseignés)
function checkResponse($stateObject, $site)
{
    if($stateObject.error -eq 1) {return 0}
    if($site.reponse -and $stateObject.responseCode -ne $site.reponse) {return 0}
    if($site.contains -and !$stateObject.responseFromServer.Contains($site.contains)) {return 0}
    return 1
}

# Valeur de l'en-tête Host : le port n'est indiqué que s'il n'est pas le port par défaut
function hostHeader($serverName, [int]$port, [bool]$ssl)
{
    if(($ssl -and $port -eq 443) -or (!$ssl -and $port -eq 80))
    {
        return $serverName
    }
    return "$($serverName):$($port)"
}

# sites.csv (délimiteur ';') : servername;uri;https;reponse;contains;port;redirect
#   https    : 0 = HTTP, 1 = HTTPS (via CONNECT si un proxy est configuré)
#   reponse  : code HTTP attendu (celui de la réponse finale si redirect = 1)
#   contains : texte attendu dans la réponse (optionnel)
#   port     : optionnel (80 / 443 par défaut)
#   redirect : optionnel, 1 = suit les redirections 3xx (une ligne de mesure par saut, maxRedirect sauts maximum)
function Network($name)
{
    if(Test-Path -path (Join-Path $ScriptDirectory "sites.csv"))
    {
        $sites = Get-Content -Path (Join-Path $ScriptDirectory "sites.csv") -Encoding UTF8 | ConvertFrom-Csv -Delimiter ';'
    }
    else
    {
        Write-Host "[Error]" -NoNewline -ForegroundColor DarkRed; Write-Host " Fichier sites.csv introuvable"
        exit(0xDEAD)
    }

    $responseTime = New-Object System.Collections.ArrayList

    foreach($site in $sites)
    {
        $serverName = $site.servername
        $uri = $site.uri
        [bool]$ssl = ($site.https -eq 1)
        [int]$port = if($site.port){$site.port}elseif($ssl){443}else{80}
        [int]$redirect = 0
        [int]$redirectMax = if($site.redirect -eq 1){$maxRedirect}else{0}

        while($true)
        {
            $hostName = hostHeader $serverName $port $ssl
            $stateObject = initStateObject

            if($ssl -and $proxy)
            {
                # HTTPS via le proxy : mesure du CONNECT, puis requête dans le tunnel
                $requestConnect = Invoke-RequestWeb -serverName "$($serverName):$($port)" -method "CONNECT" -uri "$($serverName):$($port)" -keepalive $true -proxyAuth $proxyAuth
                $stateObject = Invoke-NetworkWeb -serverName $serverName -port $port -request $requestConnect -stateObject $stateObject -proxy $proxy -proxyAuth $proxyAuth
                if($stateObject.responseCode -eq 200)
                {
                    $stateObject.check = 1
                }
                elseif($stateObject.responseCode -eq 407)
                {
                    $stateObject.message = "Authentification proxy requise (407)"
                }
                $connectCheck = $stateObject.check
                $connectCode = $stateObject.responseCode
                addResult $responseTime $stateObject
                if($connectCheck -eq 0)
                {
                    # Pas de tunnel : inutile d'envoyer la requête HTTPS
                    $stateObject = closeSocket $true $stateObject
                    Write-Host "[Proxy Error]" -NoNewline -ForegroundColor DarkRed; Write-Host " CONNECT $($serverName):$($port) refusé (code $($connectCode))"
                    break
                }
                $stateObject = initStateObject $stateObject
                $request = Invoke-RequestWeb -serverName $hostName -method "GET" -uri $uri
            }
            elseif($proxy)
            {
                # HTTP via le proxy : URI complète + authentification proxy
                $request = Invoke-RequestWeb -serverName $hostName -method "GET" -uri "http://$($hostName)$($uri)" -proxyAuth $proxyAuth
            }
            else
            {
                $request = Invoke-RequestWeb -serverName $hostName -method "GET" -uri $uri
            }

            $stateObject = Invoke-NetworkWeb -serverName $serverName -port $port -request $request -stateObject $stateObject -proxy $proxy -proxyAuth $proxyAuth -ssl $ssl

            # Redirection 3xx : on garde la mesure du 3xx, puis on mesure la cible
            $location = $null
            if($redirect -lt $redirectMax -and $stateObject.responseCode -ge 300 -and $stateObject.responseCode -lt 400)
            {
                $location = findRedirect $stateObject.responseFromServer $ssl $serverName $port $uri
            }
            if($location)
            {
                $stateObject.check = 1
                $stateObject.message = "Redirection vers $($location.AbsoluteUri -replace ';', '%3B')"
                addResult $responseTime $stateObject
                $serverName = $location.IdnHost
                $port = $location.Port
                $ssl = ($location.Scheme -eq "https")
                $uri = $location.PathAndQuery
                $redirect++
                continue
            }

            $stateObject.check = checkResponse $stateObject $site
            addResult $responseTime $stateObject
            break
        }
    }

    finscript $responseTime $name
}
#endregion

#region Main
function auto($polling, $name)
{
    $sleep = getStartTime $polling
    Write-Host "[Sync]" -NoNewline -ForegroundColor Green; Write-Host " En cours de synchronisation..."
    Write-Host "            Temps restant $sleep secondes."
    Start-Sleep -Seconds $sleep
    while($true)
    {
        Write-Host ""
        $dateSystem = get-date -Format "dd/MM/yyyy HH:mm:ss"
        Write-Host "[Depart]" -NoNewline -ForegroundColor Green; Write-Host " Date : $dateSystem"
        Network $name
        $scnSleep = getStartTime $polling
        Write-Host "[Info]" -NoNewline -ForegroundColor Yellow; Write-Host " SLEEP = $scnSleep secondes"
        Start-sleep -seconds $scnSleep
    }
}

Write-Host "Lancement du script ntwrkperf"
auto $polling $name
#endregion
