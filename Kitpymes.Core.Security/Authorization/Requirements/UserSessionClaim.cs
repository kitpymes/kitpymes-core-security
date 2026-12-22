// -----------------------------------------------------------------------
// <copyright file="UserSessionClaim.cs" company="Kitpymes">
// Copyright (c) Kitpymes. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project docs folder for full license information.
// </copyright>
// -----------------------------------------------------------------------

namespace Kitpymes.Core.Security.Authorization.Requirements;

using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using Kitpymes.Core.Api.ApiSession;
using Kitpymes.Core.Shared.Extensions;

/// <summary>
/// Lee la sesión del usuario de su claim.
/// </summary>
internal static class UserSessionClaim
{
    /// <summary>
    /// Obtiene la sesión del usuario guardada en la claim <see cref="ApiSessionClaimTypes.User"/> de una identidad autenticada.
    /// </summary>
    /// <param name="user">Usuario de la petición.</param>
    /// <returns>La sesión, o null si no hay claim o su valor no es una sesión en JSON.</returns>
    public static UserSession? Get(ClaimsPrincipal user)
    {
        // Una petición puede traer varias identidades: la claim de una que no ha dado por buena la autenticación no autoriza.
        var authenticated = new ClaimsPrincipal(user.Identities.Where(identity => identity.IsAuthenticated));

        try
        {
            return authenticated.ToGet<UserSession>(ApiSessionClaimTypes.User);
        }
        catch (JsonException)
        {
            // Excepción a "todo catch registra la excepción": aquí no hay logger y el error es una entrada esperada
            // (una claim que no es una sesión), no un fallo del sistema. No se registra porque el mensaje de
            // JsonException puede llevar parte del valor de la claim, que es dato personal. Cuenta como sin sesión y
            // el manejador deniega.
            return null;
        }
    }
}
