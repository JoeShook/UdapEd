#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace SigyllE2E.Setup;

/// <summary>
/// <c>schema FOLDER</c> makes Sigyll's two databases; Sigyll is started on them afterwards.
/// <c>ca FOLDER</c> sets up the running Sigyll and writes <c>lab.json</c>.
/// <c>register FOLDER KEY-FILE RESULT-FILE</c> registers an app with the public key (a JWK) in the one file and
/// writes its client id to the other.
/// </summary>
internal static class SetupCommands
{
    private static async Task<int> Main(string[] args)
    {
        try
        {
            switch (args)
            {
                case ["schema", var folder]:
                    var lab = LabSettings.Read(folder);
                    await Schema.CreateAsync(lab.SigyllDb, lab.SigyllRepo);
                    await Schema.CreateAsync(lab.PortalDb, lab.SigyllRepo);
                    return 0;

                case ["ca", var folder]:
                    (await CertificateAuthority.SetUpAsync(LabSettings.Read(folder))).Write(folder);
                    return 0;

                case ["register", var folder, var keyFile, var resultFile]:
                    var clientId = await ApiApp.RegisterAsync(LabSettings.Read(folder), LabDescription.Read(folder), await File.ReadAllTextAsync(keyFile));
                    await File.WriteAllTextAsync(resultFile, clientId);
                    return 0;

                default:
                    Console.Error.WriteLine("Use: schema FOLDER | ca FOLDER | register FOLDER KEY-FILE RESULT-FILE");
                    return 2;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex);
            return 1;
        }
    }
}
