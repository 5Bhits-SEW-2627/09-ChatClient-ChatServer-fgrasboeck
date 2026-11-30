using System;
using System.Text;
using System.Threading.Tasks;


class Program
{
    // Main ist der Einstiegspunkt des C#-Programms.
    // async Task ermöglicht die Verwendung von await.
    static async Task Main(string[] args)
    {
        // Umlaute in der Konsole richtig darstellen.
        Console.InputEncoding = Encoding.UTF8;
        Console.OutputEncoding = Encoding.UTF8;

        
        // Benutzer kann auswählen, was gestartet werden soll.
        Console.WriteLine("1 = Server starten");
        Console.WriteLine("2 = Client starten");

        Console.Write("Auswahl: ");

        // Eingabe des Benutzers lesen.
        string? choice = Console.ReadLine()?.Trim();

        try
        {
            // Wenn 1 eingegeben wurde, wird der Server gestartet.
            if (choice == "1")
            {
                Console.WriteLine("[Programm] Server wird gestartet...");

                // Neues Server-Objekt erstellen.
                // Dabei wird auch das PKCS#12-Zertifikat geladen.
                SocketServer server = new SocketServer();

                // Server starten und auf Clients warten.
                await server.StartAsync();
            }

            // Wenn 2 eingegeben wurde, wird der Client gestartet.
            else if (choice == "2")
            {
                Console.WriteLine("[Programm] Client wird gestartet...");

                // Neues Client-Objekt erstellen.
                SocketClient client = new SocketClient();

                // Verbindung zum Server aufbauen.
                await client.StartAsync();
            }

            // Bei einer ungültigen Eingabe wird eine Fehlermeldung angezeigt.
            else
            {
                Console.WriteLine("[Programm] Ungültige Auswahl.");
            }
        }
        catch (Exception ex)
        {
            // z.B. Zertifikat fehlt, falsches Passwort, Port belegt
            Console.WriteLine("[Programm] Fehler: " + ex.Message);
        }
    }
}
