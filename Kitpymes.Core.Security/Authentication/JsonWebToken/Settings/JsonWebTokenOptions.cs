// -----------------------------------------------------------------------
// <copyright file="JsonWebTokenOptions.cs" company="Kitpymes">
// Copyright (c) Kitpymes. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project docs folder for full license information.
// </copyright>
// -----------------------------------------------------------------------

namespace Kitpymes.Core.Security.Authentication.JsonWebToken.Settings;

using Kitpymes.Core.Security.Authentication;
using Kitpymes.Core.Security.Authorization.Settings;
using Kitpymes.Core.Shared.Extensions;

/*
    Clase para las opciones del token de sesión JsonWebTokenOptions
    Contiene las opciones para la configuración del token de sesión
*/

/// <summary>
/// Clase para las opciones del token de sesión <c>JsonWebTokenOptions</c>.
/// Contiene las opciones para la configuración del token de sesión.
/// </summary>
/// <remarks>
/// <para>En esta clase se pueden agregar todos los métodos para las opciones del token de sesión.</para>
/// </remarks>
public class JsonWebTokenOptions
{
    /// <summary>
    /// Obtiene la configuración del token de sesión.
    /// </summary>
    public JsonWebTokenSettings JsonWebTokenSettings { get; private set; } = new JsonWebTokenSettings();

    /// <summary>
    /// Obtiene o establece un valor que indica el servicio esta habilitado.
    /// </summary>
    /// <param name="enabled">Si se habilita el servicio.</param>
    /// <returns>JsonWebTokenOptions.</returns>
    public JsonWebTokenOptions WithEnabled(bool enabled = true)
    {
        JsonWebTokenSettings.Enabled = enabled;

        return this;
    }

    /// <summary>
    /// Obtiene o establece el esquema de autenticación.
    /// </summary>
    /// <param name="authenticateScheme">Nombre del esquema de autenticación.</param>
    /// <param name="challengeScheme">Nombre del esquema de desafio.</param>
    /// <returns>JsonWebTokenOptions | ArgumentException: si authenticateScheme es nulo o vacio.</returns>
    public JsonWebTokenOptions WithScheme(string authenticateScheme = JsonWebTokenSettings.DefaultAuthenticateScheme, string challengeScheme = JsonWebTokenSettings.DefaultChallengeScheme)
    {
        JsonWebTokenSettings.AuthenticateScheme = authenticateScheme.ToThrowIfNullOrEmpty();
        JsonWebTokenSettings.ChallengeScheme = challengeScheme.ToThrowIfNullOrEmpty();

        return this;
    }

    /// <summary>
    /// Obtiene o establece si se requiere HTTPS para la dirección o autoridad de metadatos.
    /// Esto debe desactivarse solo en entornos de desarrollo.
    /// </summary>
    /// <param name="requireHttpsMetadata">Si se desea validar la vida útil del token.</param>
    /// <returns>JsonWebTokenOptions.</returns>
    public JsonWebTokenOptions WithRequireHttpsMetadata(bool requireHttpsMetadata = JsonWebTokenSettings.DefaultRequireHttpsMetadata)
    {
        JsonWebTokenSettings.RequireHttpsMetadata = requireHttpsMetadata;

        return this;
    }

    /// <summary>
    /// Obtiene o establece un valor que indica si los tokens deben tener un valor de 'caducidad'.
    /// </summary>
    /// <param name="requireExpirationTime">Si queremos que el token tenga un valor de cadicidad.</param>
    /// <returns>JsonWebTokenOptions.</returns>
    public JsonWebTokenOptions WithRequireExpirationTime(bool requireExpirationTime = JsonWebTokenSettings.DefaultRequireExpirationTime)
    {
        JsonWebTokenSettings.RequireExpirationTime = requireExpirationTime;

        return this;
    }

    /// <summary>
    /// Obtiene o establece si el token de portador debe almacenarse en Microsoft.AspNetCore.Authentication.AuthenticationProperties después de una autorización exitosa.
    /// </summary>
    /// <param name="saveToken">Si queremos que el token se guarde como propiedad.</param>
    /// <returns>JsonWebTokenOptions.</returns>
    public JsonWebTokenOptions WithSaveToken(bool saveToken = JsonWebTokenSettings.DefaultSaveToken)
    {
        JsonWebTokenSettings.SaveToken = saveToken;

        return this;
    }

    /// <summary>
    /// Obtiene o establece si los errores de validación del token deben devolverse al cliente mediante el encabezado WWW-Authenticate.
    /// </summary>
    /// <param name="includeErrorDetails">Si queremos que los errores de validación se devuelvan al cliente.</param>
    /// <returns>JsonWebTokenOptions.</returns>
    public JsonWebTokenOptions WithIncludeErrorDetails(bool includeErrorDetails = JsonWebTokenSettings.DefaultIncludeErrorDetails)
    {
        JsonWebTokenSettings.IncludeErrorDetails = includeErrorDetails;

        return this;
    }

    /// <summary>
    /// Valida la vida útil del token.
    /// </summary>
    /// <param name="validateLifetime">Si se desea validar la vida útil del token.</param>
    /// <returns>JsonWebTokenOptions.</returns>
    public JsonWebTokenOptions WithValidateLifetime(bool validateLifetime = JsonWebTokenSettings.DefaultValidateLifetime)
    {
        JsonWebTokenSettings.ValidateLifetime = validateLifetime;

        return this;
    }

    /// <summary>
    /// Margen de reloj, en segundos, que se tolera al validar las fechas del token.
    /// </summary>
    /// <param name="clockSkewSeconds">Segundos de margen; 0 para no tolerar ninguno.</param>
    /// <returns>JsonWebTokenOptions | SharedException: si clockSkewSeconds es negativo.</returns>
    public JsonWebTokenOptions WithClockSkew(int clockSkewSeconds = JsonWebTokenSettings.DefaultClockSkewSeconds)
    {
        JsonWebTokenSettings.ClockSkewSeconds = clockSkewSeconds.ToThrowIfLess(0);

        return this;
    }

    /// <summary>
    /// Obtiene o establece la configuración del tiempo de expiración del token de sesión.
    /// </summary>
    /// <param name="days">Valor en días.</param>
    /// <param name="hours">Valor en horas.</param>
    /// <param name="minutes">Valor en minutos.</param>
    /// <param name="seconds">Valor en segundos.</param>
    /// <returns>JsonWebTokenOptions | SharedException: si algún valor es menor que cero, si todos son 0 o si la suma es demasiado grande.</returns>
    public JsonWebTokenOptions WithExpire(int days = ExpireSettings.DefaultDays, int hours = ExpireSettings.DefaultHours, int minutes = ExpireSettings.DefaultMinutes, int seconds = ExpireSettings.DefaultSeconds)
    {
        var expire = new ExpireSettings
        {
            Days = days.ToThrowIfLess(0),
            Hours = hours.ToThrowIfLess(0),
            Minutes = minutes.ToThrowIfLess(0),
            Seconds = seconds.ToThrowIfLess(0),
        };

        // Con todo a 0, el token caduca al crearse: se avisa aquí, al configurar, y no al crear el primer token.
        // Se comprueba antes de guardarlo: si se captura la excepción, las opciones no se quedan con la caducidad 0.
        _ = expire.ToDurationOrThrow();

        JsonWebTokenSettings.Expire = expire;

        return this;
    }

    /// <summary>
    /// Obtiene o establece la clave pública de sesión.
    /// </summary>
    /// <param name="publicKey">Clave única.</param>
    /// <returns>JsonWebTokenOptions | ArgumentException: si key es nulo o vacio.</returns>
    public JsonWebTokenOptions WithPublicKey(string publicKey)
    {
        JsonWebTokenSettings.PublicKey = publicKey.ToThrowIfNullOrEmpty(nameof(publicKey));

        return this;
    }

    /// <summary>
    /// Obtiene o establece la clave privada de sesión.
    /// </summary>
    /// <param name="privateKey">Clave única.</param>
    /// <returns>JsonWebTokenOptions | ArgumentException: si key es nulo o vacio.</returns>
    public JsonWebTokenOptions WithPrivateKey(string privateKey)
    {
        JsonWebTokenSettings.PrivateKey = privateKey.ToThrowIfNullOrEmpty(nameof(privateKey));

        return this;
    }

    /// <summary>
    /// Nombre del cliente a validar.
    /// </summary>
    /// <param name="issuer">Emisor a validar.</param>
    /// <returns>JsonWebTokenOptions | ArgumentException: si issuer es nulo o vacio.</returns>
    public JsonWebTokenOptions WithIssuer(string issuer)
    {
        JsonWebTokenSettings.Issuer = issuer.ToThrowIfNullOrEmpty(nameof(issuer));

        return this;
    }

    /// <summary>
    /// Nombre del receptor a validar.
    /// </summary>
    /// <param name="audience">Audiencia a validar.</param>
    /// <returns>JsonWebTokenOptions | ArgumentException: si audience es nulo o vacio.</returns>
    public JsonWebTokenOptions WithAudience(string audience)
    {
        JsonWebTokenSettings.Audience = audience.ToThrowIfNullOrEmpty(nameof(audience));

        return this;
    }
}
