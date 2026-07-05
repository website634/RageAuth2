namespace RageAuth.SecureLoader;

public sealed class LoaderSecurityException : Exception
{
    public LoaderSecurityException(string message) : base(message)
    {
    }

    public LoaderSecurityException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
