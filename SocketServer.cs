using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;

public class SocketServer
{
    // Speichert alle aktuell verbundenen TLS-Clients.
    // Jeder Client besitzt einen eigenen SslStream.
    private readonly ConcurrentDictionary<SslStream, SemaphoreSlim> clients = new();

    // Hier wird unser Server-Zertifikat gespeichert.
    private readonly X509Certificate2 serverCertificate;

    // TCP-Port, auf dem der Server auf Verbindungen wartet.
    private readonly int port = 5000;

    // Passwort der Datei server.p12 (siehe SSL/zertifikat-erstellen.ps1).
    private const string CertificatePassword = "Chat2026!";

    // Konstruktor: Wird beim Erstellen des SocketServer-Objekts aufgerufen.
    public SocketServer()
    {
        // Pfad zum SSL-Ordner im Programmverzeichnis.
        string certificatePath = Path.Combine(
            AppContext.BaseDirectory,
            "SSL",
            "server.p12"
        );

        // Überprüfen, ob das Zertifikat gefunden wird.
        Console.WriteLine("[Server] Zertifikat: " + certificatePath);

        if (!File.Exists(certificatePath))
            throw new FileNotFoundException("Server-Zertifikat nicht gefunden.", certificatePath);

        // Zertifikat inklusive privatem Schlüssel laden und im FELD speichern.
        // (Vorher stand hier "X509Certificate2 serverCertificate = ...". Das war eine neue
        //  lokale Variable – das Feld blieb null und der TLS-Handshake ist abgestürzt.)
        //
        // Kein EphemeralKeySet: Unter Windows kann SslStream (SChannel) mit einem
        // nur im Speicher gehaltenen Schlüssel keinen Handshake durchführen.
#pragma warning disable SYSLIB0057 // ab .NET 9 als veraltet markiert, funktioniert aber weiterhin
        serverCertificate = new X509Certificate2(
            certificatePath,
            CertificatePassword
        );
#pragma warning restore SYSLIB0057

        Console.WriteLine("[Server] Zertifikat geladen: " + serverCertificate.Subject);
    }

    // Startet den TCP-Socketserver.
    public async Task StartAsync()
    {
        // TCP-Server erstellen.
        // IPAddress.Any bedeutet, dass alle lokalen Netzwerkschnittstellen
        // verwendet werden.
        TcpListener server = new TcpListener(
            IPAddress.Any,
            port
        );

        // Server starten und Port öffnen.
        server.Start();

        Console.WriteLine("[Server] Gestartet auf Port " + port);
        Console.WriteLine("[Server] TLS ist aktiviert.");

        try
        {
            // Endlosschleife: Wartet dauerhaft auf neue Clients.
            while (true)
            {
                // Wartet asynchron auf eine neue TCP-Verbindung.
                TcpClient client = await server.AcceptTcpClientAsync();

                Console.WriteLine("[Server] Neuer Client verbunden: " + client.Client.RemoteEndPoint);

                // Für jeden Client wird eine eigene Aufgabe gestartet.
                // Dadurch können mehrere Clients gleichzeitig verbunden sein.
                _ = HandleClientAsync(client);
            }
        }
        finally
        {
            // Server schließen, falls die Methode beendet wird.
            server.Stop();
        }
    }

    // Verarbeitet einen einzelnen verbundenen Client.
    private async Task HandleClientAsync(TcpClient client)
    {
        // Aus der normalen TCP-Verbindung wird ein TLS-Datenstrom.
        // SslStream übernimmt später die Ver- und Entschlüsselung.
        using (client)
        using (SslStream ssl = new SslStream(client.GetStream(), false))
        {
            try
            {
                // TLS-Handshake auf der Serverseite durchführen.
                await ssl.AuthenticateAsServerAsync(
                    serverCertificate,

                    // false = Client benötigt kein eigenes Zertifikat.
                    clientCertificateRequired: false,

                    // .NET wählt die verfügbaren sicheren TLS-Versionen.
                    enabledSslProtocols: SslProtocols.None,

                    // Keine zusätzliche Online-Prüfung des Widerrufsstatus.
                    checkCertificateRevocation: false
                );

                // Ausgehandelte TLS-Version und Verschlüsselung anzeigen.
                Console.WriteLine(
                    $"[Server] TLS-Verbindung hergestellt! ({ssl.SslProtocol}, {ssl.NegotiatedCipherSuite})"
                );

                // Für diesen Client eine Schreibsperre anlegen.
                // Damit nicht mehrere Nachrichten gleichzeitig
                // in denselben Stream geschrieben werden.
                clients.TryAdd(ssl, new SemaphoreSlim(1, 1));

                // StreamReader liest die empfangenen TLS-Daten als Text.
                using StreamReader reader = new StreamReader(
                    ssl,
                    Encoding.UTF8,
                    false,
                    1024,
                    true
                );

                // Nachrichten werden zeilenweise empfangen.
                string? message;

                while ((message = await reader.ReadLineAsync()) != null)
                {
                    // Empfangene Nachricht in der Serverkonsole anzeigen.
                    Console.WriteLine(message);

                    // Nachricht an alle anderen Clients weiterleiten.
                    await BroadcastMessageAsync(message, ssl);
                }
            }
            catch (Exception ex)
            {
                // Fehler ausgeben, beispielsweise bei einem
                // fehlgeschlagenen TLS-Handshake oder Verbindungsabbruch.
                Console.WriteLine("[Server] Fehler: " + ex.Message);
            }
            finally
            {
                // Client aus der Liste entfernen.
                if (clients.TryRemove(ssl, out SemaphoreSlim? writeLock))
                {
                    // Schreibsperre freigeben und entsorgen.
                    writeLock.Dispose();
                }

                Console.WriteLine("[Server] Client getrennt.");
            }
        }
    }

    // Sendet eine Nachricht an alle verbundenen Clients,
    // außer an den Client, der die Nachricht gesendet hat.
    private async Task BroadcastMessageAsync(
        string message,
        SslStream sender)
    {
        // Alle momentan verbundenen Clients durchlaufen.
        foreach (var entry in clients)
        {
            SslStream client = entry.Key;
            SemaphoreSlim writeLock = entry.Value;

            // Der Absender bekommt seine eigene Nachricht nicht zurück.
            if (client == sender)
                continue;

            try
            {
                // Schreibsperre anfordern.
                await writeLock.WaitAsync();

                try
                {
                    // Nachricht in Bytes umwandeln.
                    // Der Zeilenumbruch dient zur Abgrenzung
                    // einzelner Chatnachrichten.
                    byte[] data = Encoding.UTF8.GetBytes(message + "\n");

                    // Nachricht über TLS verschlüsselt übertragen.
                    await client.WriteAsync(data, 0, data.Length);

                    // Sicherstellen, dass die Daten weitergegeben werden.
                    await client.FlushAsync();
                }
                finally
                {
                    // Schreibsperre wieder freigeben.
                    writeLock.Release();
                }
            }
            catch (Exception ex)
            {
                // Fehler beim Senden eines einzelnen Clients anzeigen
                // (z.B. wenn der Client gerade die Verbindung trennt).
                Console.WriteLine("[Server] Sendefehler: " + ex.Message);
            }
        }
    }
}
