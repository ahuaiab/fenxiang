using System.Reflection;

namespace Fenxiang.Tests;

/// <summary>
/// Lightweight, zero-dependency test runner. Discovers every
/// <c>[Test] public static void</c> method in this assembly, runs them one by
/// one, prints PASS/FAIL, and exits 0 only when every test passes.
/// </summary>
internal static class Program
{
    private static int Main()
    {
        var assembly = typeof(Program).Assembly;

        var tests = new List<(string Name, MethodInfo Method)>();
        foreach (var type in assembly.GetTypes())
        {
            if (!type.IsClass || type.IsAbstract)
                continue;

            var methods = type.GetMethods(
                BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly);

            foreach (var method in methods)
            {
                if (method.GetCustomAttribute<TestAttribute>() is null)
                    continue;
                if (method.GetParameters().Length != 0)
                    continue;
                if (method.ReturnType != typeof(void))
                    continue;

                tests.Add((type.Name + "." + method.Name, method));
            }
        }

        tests.Sort((a, b) => string.CompareOrdinal(a.Name, b.Name));

        Console.WriteLine($"Fenxiang.Tests — running {tests.Count} test(s)");
        Console.WriteLine(new string('-', 60));

        var passed = 0;
        var failed = 0;
        var failures = new List<string>();

        foreach (var (name, method) in tests)
        {
            try
            {
                method.Invoke(null, null);
                passed++;
                Console.WriteLine($"PASS  {name}");
            }
            catch (TargetInvocationException tie)
            {
                var inner = tie.InnerException ?? tie;
                failed++;
                failures.Add($"{name}: {inner.GetType().Name}: {inner.Message}");
                Console.WriteLine($"FAIL  {name}");
                Console.WriteLine($"        {inner.GetType().Name}: {inner.Message}");
            }
            catch (Exception ex)
            {
                failed++;
                failures.Add($"{name}: {ex.GetType().Name}: {ex.Message}");
                Console.WriteLine($"FAIL  {name}");
                Console.WriteLine($"        {ex.GetType().Name}: {ex.Message}");
            }
        }

        Console.WriteLine(new string('-', 60));
        Console.WriteLine($"SUMMARY passed={passed} failed={failed} total={tests.Count}");

        if (failed > 0)
        {
            Console.WriteLine();
            Console.WriteLine("FAILURES:");
            foreach (var failure in failures)
                Console.WriteLine("  - " + failure);
            return 1;
        }

        return 0;
    }
}
