#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using UdapEd.Shared.Model;

namespace UdapEd.Server.Certificates;

/// <summary>
/// The test certificates that ship with this UdapEd, found by the name a page posts. A page names one of the
/// packaged entries; the server never opens a path a caller made up. A name that is not on the list is
/// answered without the file system being asked anything.
/// </summary>
public sealed class PackagedCertificates
{
    /// <summary>The folder, under the server's own, that holds the packaged certificates.</summary>
    public const string Folder = "CertificateStore";

    public const string Refusal = "That is not one of the test certificates packaged with UdapEd.";

    private readonly string _folder;
    private readonly Dictionary<string, string> _paths = new(StringComparer.Ordinal);

    /// <param name="folder">The folder the packaged certificates are in.</param>
    public PackagedCertificates(string folder)
    {
        _folder = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder)) + Path.DirectorySeparatorChar;

        var names = PrePackagedClientCerts.Entries.Select(entry => entry.CertificateName)
            .Concat(PrePackagedCertificationCerts.Entries.Select(entry => entry.CertificateName))
            .Append(PrePackagedClientCerts.MutualTls);

        foreach (var name in names)
        {
            // An entry is named as the pages have always posted it, with or without the folder in front. Only
            // its file name counts: every packaged certificate is a file directly in the one folder.
            var path = Path.GetFullPath(Path.Combine(_folder, Path.GetFileName(name)));

            if (!path.StartsWith(_folder, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"The packaged certificate \"{name}\" is not a file in {Folder}.");
            }

            _paths[name] = path;
        }
    }

    /// <summary>The names a page may post.</summary>
    public IReadOnlyCollection<string> Names => _paths.Keys;

    /// <summary>The file of a packaged certificate, or null when <paramref name="posted"/> is not the name of one.</summary>
    public string? PathOf(string? posted) => posted != null && _paths.TryGetValue(posted, out var path) ? path : null;
}
