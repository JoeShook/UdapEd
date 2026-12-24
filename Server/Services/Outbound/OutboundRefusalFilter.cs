#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace UdapEd.Server.Services.Outbound;

/// <summary>
/// An address UdapEd would not connect to is the caller's mistake, not the server's: where a controller lets the
/// refusal through, the answer is a bad request that says why, never an internal error.
/// </summary>
public sealed class OutboundRefusalFilter : IExceptionFilter
{
    public void OnException(ExceptionContext context)
    {
        if (OutboundAddressRefusedException.In(context.Exception) is { } refused)
        {
            context.Result = new BadRequestObjectResult(refused.Message);
            context.ExceptionHandled = true;
        }
    }
}
