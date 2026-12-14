using System;
using System.IO;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;

public class SocketClient
{
    // Derselbe Port wie beim Server.
    private readonly int port = 5000;

    // Wird auf true gesetzt, wenn der Benutzer /exit eingibt.
    // Dann ist der Abbruch des Empfangs kein Fehler.
    private volatile bool exiting = false;

    // Startet den Client.
    public async Task StartAsync()
    {
        try
        {
            // IP-Adresse des Servers abfragen.
            Console.Write("IP-Adresse des Servers: ");

            string? serverIp = Console.ReadLine();

            // Falls keine IP eingegeben wurde, localhost verwenden.
            if (string.IsNullOrWhiteSpace(serverIp))
                serverIp = "127.0.0.1";

            // Benutzernamen abfragen.
            Console.Write("Benutzername: ");

            string? username = Console.ReadLine();

            if (string.IsNullOrWhiteSpace(username))
                username = "Client";

            // Pfad zum öffentlichen Server-Zertifikat bestimmen.
            string certificatePath = Path.Combine(
                AppContext.BaseDirectory,
                "SSL",
                "server.crt"
            );

            // Öffentliches Zertifikat laden.
            // Der Client benötigt keinen privaten Schlüssel.
#pragma warning disable SYSLIB0057 // ab .NET 9 als veraltet markiert, funktioniert aber weiterhin
            using X509Certificate2 trustedCertificate =
                new X509Certificate2(certificatePath);
#pragma warning restore SYSLIB0057

            // Fingerprint des vertrauenswürdigen Zertifikats speichern.
            // Dieser Wert dient zum späteren Vergleich.
            string expectedThumbprint =
                trustedCertificate.Thumbprint;

            // TCP-Client erstellen.
            using TcpClient client = new TcpClient();

            // Verbindung zum Server aufbauen.
            await client.ConnectAsync(serverIp, port);

            Console.WriteLine("[Client] TCP-Verbindung hergestellt.");

            // TLS-Datenstrom erstellen.
            // Die Zertifikatsprüfung erfolgt über die Callback-Methode.
            using SslStream ssl = new SslStream(
                client.GetStream(),
                false,

                // Diese Methode wird während des TLS-Handshakes aufgerufen.
                (sender, certificate, chain, errors) =>
                {
                    // Wenn kein Zertifikat übermittelt wird,
                    // darf keine Verbindung aufgebaut werden.
                    if (certificate == null)
                        return false;

                    // Vom Server erhaltenes Zertifikat laden.
                    using X509Certificate2 presentedCertificate =
                        new X509Certificate2(certificate);

                    // Fingerprint des Server-Zertifikats vergleichen.
                    // Nur bei Übereinstimmung wird es akzeptiert
                    // ("Certificate Pinning"). Deshalb stören die
                    // Fehler eines selbst signierten Zertifikats nicht.
                    return string.Equals(
                        presentedCertificate.Thumbprint,
                        expectedThumbprint,
                        StringComparison.OrdinalIgnoreCase
                    );
                }
            );

            // TLS-Handshake auf der Clientseite durchführen.
            // Hierbei wird serverIp als Zielname übergeben.
            await ssl.AuthenticateAsClientAsync(
                serverIp,
                null,
                SslProtocols.None,
                false
            );

            Console.WriteLine($"[Client] TLS-Verbindung hergestellt! ({ssl.SslProtocol}, {ssl.NegotiatedCipherSuite})");
            Console.WriteLine("[Client] Du kannst jetzt Nachrichten schreiben.");
            Console.WriteLine("Mit /exit kannst du den Client beenden.");

            // StreamReader liest empfangene Nachrichten.
            // Der letzte Parameter true bedeutet,
            // dass der SslStream nicht geschlossen wird.
            using StreamReader reader = new StreamReader(
                ssl,
                Encoding.UTF8,
                false,
                1024,
                true
            );

            // StreamWriter sendet Nachrichten.
            using StreamWriter writer = new StreamWriter(
                ssl,
                new UTF8Encoding(false),
                1024,
                true
            );

            // Jede Nachricht wird direkt übertragen.
            writer.AutoFlush = true;

            // Empfangsaufgabe starten.
            // Dadurch können während des Schreibens
            // gleichzeitig Nachrichten empfangen werden.
            Task receiveTask = Task.Run(async () =>
            {
                try
                {
                    string? message;

                    // Nachrichten zeilenweise empfangen.
                    while ((message = await reader.ReadLineAsync()) != null)
                    {
                        Console.WriteLine();
                        Console.WriteLine(message);
                        Console.Write("> ");
                    }

                    // ReadLine liefert null = Server hat die Verbindung beendet.
                    if (!exiting)
                    {
                        Console.WriteLine();
                        Console.WriteLine("[Client] Der Server hat die Verbindung beendet.");
                        // Die Sendeschleife wartet noch auf Console.ReadLine() – Programm beenden.
                        Environment.Exit(0);
                    }
                }
                catch (Exception ex)
                {
                    // Beim eigenen /exit wird der Stream absichtlich geschlossen – kein Fehler.
                    if (!exiting)
                    {
                        Console.WriteLine(
                            "[Client] Empfangsfehler: " + ex.Message
                        );
                        Environment.Exit(1);
                    }
                }
            });

            // Endlosschleife für das Senden von Nachrichten.
            while (true)
            {
                Console.Write("> ");

                // Eingabe aus der Konsole lesen.
                string? message = Console.ReadLine();

                if (message == null)
                    break;

                // /exit beendet die Verbindung.
                if (message.Equals(
                    "/exit",
                    StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }

                // Leere Nachrichten nicht senden.
                if (string.IsNullOrWhiteSpace(message))
                    continue;

                // Benutzername vor die Nachricht setzen.
                string fullMessage = ChatMessageFormatter.Format(username, message);

                // Nachricht über den TLS-Stream senden.
                // SslStream verschlüsselt die Daten automatisch.
                await writer.WriteLineAsync(fullMessage);
            }

            Console.WriteLine("[Client] Verbindung wird beendet.");

            // Verbindung schließen. Dadurch endet auch das Lesen in receiveTask.
            // (Vorher wurde zuerst auf receiveTask gewartet – das Programm
            //  hing dann für immer, weil die Verbindung noch offen war.)
            exiting = true;
            ssl.Close();
            client.Close();

            await receiveTask;
        }
        catch (Exception ex)
        {
            // Fehler ausgeben, beispielsweise:
            // - Server nicht erreichbar
            // - Zertifikat nicht gefunden
            // - TLS-Handshake fehlgeschlagen
            Console.WriteLine("[Client Fehler]: " + ex.Message);
        }
    }
}
