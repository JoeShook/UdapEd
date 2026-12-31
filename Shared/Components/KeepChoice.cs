#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Components;

/// <summary>
/// Whether the person wants the certificate file they are opening kept among their own. Handed to
/// <see cref="Password_Dialog"/>, which then asks; left out, the dialog asks for the password alone.
/// </summary>
public sealed class KeepChoice
{
    public bool Keep { get; set; }
}
