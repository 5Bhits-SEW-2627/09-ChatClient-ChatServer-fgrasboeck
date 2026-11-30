# Erzeugt ein neues, selbst signiertes TLS-Zertifikat für den Chat-Server (Windows PowerShell).
# Ausführen im Ordner "certs":   powershell -ExecutionPolicy Bypass -File .\zertifikat-erstellen.ps1
#
# Ergebnis:
#   server.p12  – Zertifikat + privater Schlüssel (nur für den Server!), Passwort: Chat2026!
#   server.crt  – öffentliches Zertifikat (bekommen alle Clients)

$password = ConvertTo-SecureString -String "Chat2026!" -Force -AsPlainText

$cert = New-SelfSignedCertificate `
    -Subject "CN=ChatServer" `
    -DnsName "ChatServer", "localhost" `
    -KeyAlgorithm RSA -KeyLength 2048 `
    -HashAlgorithm SHA256 `
    -KeyExportPolicy Exportable `
    -KeyUsage DigitalSignature, KeyEncipherment `
    -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.1") `
    -NotAfter (Get-Date).AddYears(2) `
    -CertStoreLocation "Cert:\CurrentUser\My"

Export-PfxCertificate -Cert $cert -FilePath ".\server.p12" -Password $password | Out-Null
Export-Certificate    -Cert $cert -FilePath ".\server.crt" -Type CERT          | Out-Null

# Aus dem Windows-Zertifikatsspeicher wieder entfernen (wir brauchen nur die Dateien)
Remove-Item -Path ("Cert:\CurrentUser\My\" + $cert.Thumbprint)

Write-Host "Fertig: server.p12 und server.crt erstellt."
Write-Host "SHA-1-Fingerabdruck: $($cert.Thumbprint)"
