// Setzt den Nachrichtenkopf aus Benutzername und Text zusammen.
// Reine Textverarbeitung: keine Konsole, kein Netzwerk.
public class ChatMessageFormatter
{
    public static string Format(string username, string message)
    {
        return $"[{username}]: {message}";
    }
}
