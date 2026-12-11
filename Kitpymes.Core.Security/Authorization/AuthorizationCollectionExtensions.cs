// -----------------------------------------------------------------------
// <copyright file="AuthorizationCollectionExtensions.cs" company="Kitpymes">
// Copyright (c) Kitpymes. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project docs folder for full license information.
// </copyright>
// -----------------------------------------------------------------------

namespace Kitpymes.Core.Security.Authorization;

using System;
using System.Linq;
using Kitpymes.Core.Security.Authentication;
using Kitpymes.Core.Security.Authentication.JsonWebToken.Settings;
using Kitpymes.Core.Security.Authorization.Settings;
using Kitpymes.Core.Shared.Extensions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Configuration;
using Kitpymes.Core.Security.Authorization.Requirements;

/*
   Clase de extensión AuthorizationCollectionExtensions
   Contiene las extensiones de los servicios para la autorización
*/

/// <summary>
/// Clase de extensión <c>AuthorizationCollectionExtensions</c>.
/// Contiene las extensiones de los servicios para la autorización.
/// </summary>
/// <remarks>
/// <para>En esta clase se pueden agregar todas las extensiones de los servicios para la autorización.</para>
/// </remarks>
public static class AuthorizationCollectionExtensions
{
    /// <summary>
    /// Carga el servicio de autorización.
    /// </summary>
    /// <param name="services">Colección de servicios.</param>
    /// <param name="settings">Configuración del servicio de autorización.</param>
    /// <returns>IServiceCollection.</returns>
    public static IServiceCollection LoadAuthorization(this IServiceCollection services, AuthorizationSettings? settings)
    => LoadAuthorization(
            services,
            settings,
            () => services.ToService<IConfiguration>()?.GetSection(nameof(SecuritySettings))?.Get<SecuritySettings>()?.AuthenticationSettings);

    /// <summary>
    /// Carga la autorización con los ajustes de autenticación que se le dan (los de <c>LoadSecurity</c>), no los de
    /// <see cref="IConfiguration"/>.
    /// </summary>
    /// <param name="services">Colección de servicios.</param>
    /// <param name="settings">Ajustes de la autorización.</param>
    /// <param name="authentication">Ajustes de la autenticación, para el esquema de la política por defecto.</param>
    /// <returns>IServiceCollection.</returns>
    internal static IServiceCollection LoadAuthorization(IServiceCollection services, AuthorizationSettings? settings, Func<AuthenticationSettings?> authentication)
    {
        settings.ToThrowIfNullOrEmpty();

        if (settings.Enabled == true)
        {
            void Options(AuthorizationOptions x)
            {
                if (!settings.DefaultPolicy.ToIsNullOrEmpty())
                {
                    var builder = new AuthorizationPolicyBuilder();

                    if (settings.DefaultPolicy.RequiredSchemes == true)
                    {
                        var authenticationSettings = authentication();

                        if (authenticationSettings?.Enabled == true)
                        {
                            if (authenticationSettings.JsonWebTokenSettings?.Enabled == true)
                            {
                                var authenticateScheme = authenticationSettings.JsonWebTokenSettings.AuthenticateScheme
                                    .ToDefaultIfNullOrEmpty(JsonWebTokenSettings.DefaultAuthenticateScheme);

                                builder.AddAuthenticationSchemes(authenticateScheme);
                            }
                        }
                    }

                    if (settings.DefaultPolicy.RequireAuthenticatedUser == true)
                    {
                        builder.RequireAuthenticatedUser();
                    }

                    // Sólo se sustituye la política si hay algo que poner: un esquema o RequireAuthenticatedUser.
                    var replace = builder.AuthenticationSchemes.Count > 0 || settings.DefaultPolicy.RequireAuthenticatedUser == true;

                    // Una política sin requisitos no se puede construir: con sólo RequiredSchemes, se parte de la política
                    // por defecto vigente (la de ASP.NET Core, usuario autenticado, o la que ya tuviera la aplicación),
                    // con sus requisitos y esquemas, y se le añaden los esquemas.
                    if (builder.Requirements.Count == 0)
                    {
                        builder.Combine(x.DefaultPolicy);
                    }

                    if (replace)
                    {
                        x.DefaultPolicy = builder.Build();
                    }
                }

                if (!settings.Policies.ToIsNullOrEmpty())
                {
                    if (settings.Policies.Roles is not null && settings.Policies.Roles.Any())
                    {
                        foreach (var role in settings.Policies.Roles)
                        {
                            x.AddPolicy(role, policy => policy.Requirements.Add(new RoleRequirement(role)));
                        }
                    }

                    if (settings.Policies.Permissions is not null && settings.Policies.Permissions.Any())
                    {
                        foreach (var permission in settings.Policies.Permissions)
                        {
                            x.AddPolicy(permission, policy => policy.Requirements.Add(new PermissionRequirement(permission)));
                        }
                    }
                }
            }

            services.AddAuthorization(Options);

            services.AddTransient<IAuthorizationHandler, RoleRequirementHandler>();
            services.AddTransient<IAuthorizationHandler, PermissionRequirementHandler>();
        }

        return services;
    }
}