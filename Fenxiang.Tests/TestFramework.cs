namespace Fenxiang.Tests;

/// <summary>Marks a public static parameterless method as a test case.</summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false, Inherited = false)]
internal sealed class TestAttribute : Attribute
{
}

/// <summary>Thrown by the assertion helpers when a check fails.</summary>
internal sealed class TestFailureException : Exception
{
    public TestFailureException(string message) : base(message)
    {
    }
}

/// <summary>Minimal assertion helpers for the lightweight test runner.</summary>
internal static class Check
{
    public static void True(bool condition, string message)
    {
        if (!condition)
            throw new TestFailureException(message);
    }

    public static void False(bool condition, string message)
    {
        if (condition)
            throw new TestFailureException(message);
    }

    public static void Null(object? value, string message)
    {
        if (value is not null)
            throw new TestFailureException($"{message}: expected null but got '{value}'");
    }

    public static void NotNull(object? value, string message)
    {
        if (value is null)
            throw new TestFailureException($"{message}: expected non-null");
    }

    public static void Equal<T>(T expected, T actual, string message)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new TestFailureException($"{message}: expected <{expected}> but got <{actual}>");
    }

    /// <summary>Asserts <paramref name="actual"/> equals the lowercase hex <paramref name="expectedHex"/>.</summary>
    public static void Hex(string expectedHex, byte[] actual, string message)
    {
        ArgumentNullException.ThrowIfNull(actual);
        var expected = Convert.FromHexString(expectedHex);
        if (!expected.AsSpan().SequenceEqual(actual))
            throw new TestFailureException(
                $"{message}: expected {expectedHex} but got {Convert.ToHexString(actual).ToLowerInvariant()}");
    }

    public static void BytesEqual(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual, string message)
    {
        if (!expected.SequenceEqual(actual))
            throw new TestFailureException(
                $"{message}: expected {Convert.ToHexString(expected)} but got {Convert.ToHexString(actual)}");
    }

    public static void Throws<TException>(Action action, string message)
        where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException)
        {
            return;
        }
        catch (Exception ex)
        {
            throw new TestFailureException(
                $"{message}: expected {typeof(TException).Name} but got {ex.GetType().Name}: {ex.Message}");
        }

        throw new TestFailureException($"{message}: expected {typeof(TException).Name} but nothing was thrown");
    }
}

/// <summary>Creates a unique temporary directory under the test output folder and deletes it on dispose.</summary>
internal sealed class TempDir : IDisposable
{
    public string Path { get; }

    public TempDir()
    {
        Path = System.IO.Path.Combine(
            AppContext.BaseDirectory,
            "_testtmp",
            Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path);
    }

    public string Combine(params string[] parts)
        => System.IO.Path.Combine(new[] { Path }.Concat(parts).ToArray());

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(Path))
                Directory.Delete(Path, recursive: true);
        }
        catch
        {
            // Best effort cleanup; leftover temp dirs must never fail a test.
        }
    }
}
