#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Reflection;
using System.Security.Cryptography;
using Xunit.Sdk;

#pragma warning disable SYSLIB5006 // ML-DSA is marked experimental in .NET 10

namespace UdapEd.Server.Tests;

/// <summary>Why a test that needs a real ML-DSA key is skipped here; null where the platform makes them.</summary>
internal static class MlDsaHere
{
    public static string? SkipReason { get; } =
        MLDsa.IsSupported ? null : "Needs ML-DSA from the platform: OpenSSL 3.5 or later, or a Windows that has it.";
}

/// <summary>A test that needs a real ML-DSA key. It is skipped where the platform cannot make one.</summary>
public sealed class MlDsaFactAttribute : FactAttribute
{
    public MlDsaFactAttribute() => Skip = MlDsaHere.SkipReason;
}

/// <summary>
/// One row of a theory, as <see cref="InlineDataAttribute"/> is, that needs a real ML-DSA key. The row alone is
/// skipped where the platform cannot make one; the rows for other keys run.
/// </summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = true)]
public sealed class MlDsaInlineDataAttribute : DataAttribute
{
    private readonly object?[] _row;

    public MlDsaInlineDataAttribute(params object?[] row)
    {
        _row = row;
        Skip = MlDsaHere.SkipReason;
    }

    public override IEnumerable<object?[]> GetData(MethodInfo testMethod) => [_row];
}
