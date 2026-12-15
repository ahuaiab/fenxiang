namespace Fenxiang.Tests;

/// <summary>
/// In-memory <see cref="Core.Startup.IContextMenuStore"/> for offline tests.
/// </summary>
internal sealed class MemoryContextMenuStore : Core.Startup.IContextMenuStore
{
    private const char Separator = '\u001f';
    private readonly HashSet<string> _subKeys = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _values = new(StringComparer.OrdinalIgnoreCase);

    public bool SubKeyExists(string subKey)
    {
        if (_subKeys.Contains(subKey))
            return true;

        var prefix = subKey + Separator.ToString();
        return _values.Keys.Any(key =>
            key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
    }

    public string? GetValue(string subKey, string? valueName)
        => _values.TryGetValue(Key(subKey, valueName), out var value) ? value : null;

    public void SetValue(string subKey, string? valueName, string value)
    {
        _subKeys.Add(subKey);
        _values[Key(subKey, valueName)] = value;
    }

    public void DeleteSubKeyTree(string subKey)
    {
        _subKeys.RemoveWhere(key =>
            string.Equals(key, subKey, StringComparison.OrdinalIgnoreCase)
            || key.StartsWith(subKey + "\\", StringComparison.OrdinalIgnoreCase));

        var prefixes = new[]
        {
            subKey + Separator.ToString(),
            subKey + "\\",
        };
        var matches = _values.Keys
            .Where(key => prefixes.Any(prefix =>
                key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)))
            .ToList();
        foreach (var match in matches)
            _values.Remove(match);
    }

    private static string Key(string subKey, string? valueName)
        => subKey + Separator.ToString() + (valueName ?? string.Empty);
}

internal sealed class ContextMenuManagerTests
{
    private static string ExecutablePath()
        => Path.Combine(AppContext.BaseDirectory, "Fenxiang.App.exe");

    [Test]
    public static void ContextMenu_Enable_CreatesLabelIconAndCommand()
    {
        var store = new MemoryContextMenuStore();
        var manager = new Core.Startup.ContextMenuManager(store);
        var path = ExecutablePath();

        manager.Enable(path);

        Check.True(manager.IsEnabled(), "context menu must be enabled");
        Check.Equal(
            Core.Startup.ContextMenuManager.MenuText,
            store.GetValue(Core.Startup.ContextMenuManager.MenuKeyPath, null),
            "menu label");
        Check.Equal(
            "\"" + path + "\",0",
            store.GetValue(Core.Startup.ContextMenuManager.MenuKeyPath, "Icon"),
            "menu icon");
        Check.Equal(
            "\"" + path + "\" --shell-send \"%1\"",
            store.GetValue(Core.Startup.ContextMenuManager.CommandKeyPath, null),
            "menu command");
    }

    [Test]
    public static void ContextMenu_Disable_RemovesKeyIdempotently()
    {
        var store = new MemoryContextMenuStore();
        var manager = new Core.Startup.ContextMenuManager(store);
        manager.Enable(ExecutablePath());

        manager.Disable();
        manager.Disable();

        Check.True(!manager.IsEnabled(), "context menu must be disabled");
        Check.True(
            store.GetValue(Core.Startup.ContextMenuManager.CommandKeyPath, null) is null,
            "command value must be gone");
    }

    [Test]
    public static void ContextMenu_Apply_IsIdempotent()
    {
        var store = new MemoryContextMenuStore();
        var manager = new Core.Startup.ContextMenuManager(store);
        var path = ExecutablePath();

        manager.Apply(true, path);
        manager.Apply(true, path);
        Check.True(manager.IsEnabled(), "repeated enable must stay enabled");
        Check.Equal(
            "\"" + path + "\" --shell-send \"%1\"",
            store.GetValue(Core.Startup.ContextMenuManager.CommandKeyPath, null),
            "repeated enable command");

        manager.Apply(false, path);
        manager.Apply(false, path);
        Check.True(!manager.IsEnabled(), "repeated disable must stay disabled");
    }
}

