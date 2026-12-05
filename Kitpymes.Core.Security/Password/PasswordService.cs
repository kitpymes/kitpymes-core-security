// -----------------------------------------------------------------------
// <copyright file="PasswordService.cs" company="Kitpymes">
// Copyright (c) Kitpymes. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project docs folder for full license information.
// </copyright>
// -----------------------------------------------------------------------

namespace Kitpymes.Core.Security.Password;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Security.Cryptography;
using Kitpymes.Core.Security.Password.Settings;
using Kitpymes.Core.Shared.Extensions;
using Microsoft.AspNetCore.Cryptography.KeyDerivation;

/*
    Clase para encriptar contraseñas PasswordService
    Contiene los métodos para encriptar contraseñas
*/

/// <summary>
/// Clase para encriptar contraseñas <c>PasswordService</c>.
/// Contiene los métodos para encriptar contraseñas.
/// </summary>
/// <remarks>
/// <para>En esta interfaz se pueden agregar todos los métodos para la encriptación de contraseñas.</para>
/// </remarks>
/// <remarks>
/// Inicializa una nueva instancia de la clase <see cref="PasswordService"/>.
/// </remarks>
/// <param name="settings">Configuración de la contraseña.</param>
public class PasswordService(PasswordSettings settings)
    : IPasswordService
{
    /// <summary>
    /// Iteraciones máximas que se aceptan al leer un hash. Muy por encima de las recomendadas hoy para PBKDF2;
    /// evita que un hash con un número absurdo deje bloqueada la verificación.
    /// </summary>
    private const uint MaxIterCount = 10_000_000;

    /// <summary>
    /// Longitud máxima de la sal que se acepta al leer un hash. El coste de la verificación crece con ella;
    /// la mayor de <see cref="SaltBytesLength"/> es 64.
    /// </summary>
    private const uint MaxSaltLength = 1024;

    /// <summary>
    /// Longitud mínima de la cabecera: la marca de formato y tres enteros de 4 bytes.
    /// </summary>
    private const int MinHeaderByteLength = 13;

    private const string Digits = "0123456789";

    // Sólo ASCII: la '¿' daba problemas de teclado y de codificación al usar la contraseña (Validate la sigue aceptando).
    private const string EspecialChars = "@#%&*?_-+=";

    private const string Lowercase = "abcdefghijklmnopqrstuvwxyz";

    private const string Uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

    private PasswordSettings PasswordSettings { get; set; } = settings;

    /// <inheritdoc/>
    public string? CreateRandom()
    {
        Shared.Util.Verify.ToThrowIf($"{nameof(PasswordSettings)} is not enabled.", () => PasswordSettings.Enabled == false);

        ThrowIfMinGreaterThanMax();

        var chars = new List<char>();

        if (PasswordSettings.RequireDigit == true)
        {
            chars.Add(ToRandomChar(Digits));
        }

        if (PasswordSettings.RequireEspecialChars == true)
        {
            chars.Add(ToRandomChar(EspecialChars));
        }

        if (PasswordSettings.RequireLowercase == true)
        {
            chars.Add(ToRandomChar(Lowercase));
        }

        if (PasswordSettings.RequireUppercase == true)
        {
            chars.Add(ToRandomChar(Uppercase));
        }

        // El relleno sale de todos los caracteres permitidos, y de los especiales sólo si se piden.
        var fillChars = Digits + Lowercase + Uppercase + (PasswordSettings.RequireEspecialChars == true ? EspecialChars : string.Empty);

        var missing = PasswordSettings.RequiredMinLength!.Value - chars.Count;

        if (PasswordSettings.RequiredUniqueChars == true)
        {
            // Sin repetir: si no hay bastantes caracteres distintos, la contraseña queda corta y Validate la rechaza.
            chars.AddRange(ToRandomUnique(fillChars, missing, chars));
        }
        else
        {
            for (var i = 0; i < missing; i++)
            {
                chars.Add(ToRandomChar(fillChars));
            }
        }

        // Los obligatorios van al principio: se barajan para que su posición no se pueda adivinar.
        for (var i = chars.Count - 1; i > 0; i--)
        {
            var j = RandomNumberGenerator.GetInt32(i + 1);

            (chars[i], chars[j]) = (chars[j], chars[i]);
        }

        var plainPassword = new string(chars.ToArray());

        var errors = Validate(plainPassword);

        return errors.Count > 0 ? null : plainPassword;
    }

    /// <inheritdoc/>
    public (string? hashPassword, ReadOnlyCollection<PasswordErrorResult> errors) Create(string? plainPassword)
    {
        Shared.Util.Verify.ToThrowIf($"{nameof(PasswordSettings)} is not enabled.", () => PasswordSettings.Enabled == false);

        // Verify rechaza los hashes con más de MaxIterCount iteraciones o una sal de más de MaxSaltLength bytes:
        // crearlos daría hashes que nunca verifican y un NeedsRehash que pide regenerar en cada inicio de sesión.
        Shared.Util.Verify.ToThrowIf(
            $"{nameof(EncryptionSettings.IterCount)} supera el máximo de {MaxIterCount} iteraciones: Verify rechazaría los hashes creados.",
            () => PasswordSettings.EncryptionSettings.IterCount > MaxIterCount);

        Shared.Util.Verify.ToThrowIf(
            $"{nameof(EncryptionSettings.SaltLength)} supera el máximo de {MaxSaltLength} bytes: Verify rechazaría los hashes creados.",
            () => PasswordSettings.EncryptionSettings.SaltLength > MaxSaltLength);

        // Y los mínimos: sin iteraciones o sin sal, Verify rechaza el hash; con menos de 13 bytes de cabecera, la sal la pisa.
        Shared.Util.Verify.ToThrowIf(
            $"{nameof(EncryptionSettings.IterCount)} tiene que ser al menos 1.",
            () => PasswordSettings.EncryptionSettings.IterCount < 1);

        Shared.Util.Verify.ToThrowIf(
            $"{nameof(EncryptionSettings.SaltLength)} tiene que ser al menos 1 byte.",
            () => PasswordSettings.EncryptionSettings.SaltLength < 1);

        Shared.Util.Verify.ToThrowIf(
            $"{nameof(EncryptionSettings.HeaderByteLength)} tiene que ser al menos {MinHeaderByteLength} bytes: la marca de formato y tres enteros.",
            () => PasswordSettings.EncryptionSettings.HeaderByteLength < MinHeaderByteLength);

        ThrowIfMinGreaterThanMax();

        var errors = Validate(plainPassword);

        var hashPassword = errors.Count > 0 ? null : CreatePassword(plainPassword!);

        return (hashPassword, errors);
    }

    /// <inheritdoc/>
    public bool Verify(string? plainPassword, string? hashPassword)
    {
        // La política de contraseñas sólo se comprueba al crear (Create): si se endurece, las contraseñas guardadas
        // con la política anterior tienen que seguir entrando.
        return VerifyPassword(hashPassword, plainPassword);
    }

    /// <inheritdoc/>
    public bool NeedsRehash(string? hashPassword)
    {
        if (!TryReadHash(hashPassword, out var prf, out var iterCount, out var salt, out _))
        {
            return true;
        }

        var settings = PasswordSettings.EncryptionSettings;

        return prf != settings.KeyDerivationAlgorithm!.Value.ToEnum<KeyDerivationPrf>()
            || iterCount != settings.IterCount!.Value
            || salt.Length != settings.SaltLength!.Value;
    }

    /// <inheritdoc/>
    public ReadOnlyCollection<PasswordErrorResult> Validate(string? plainPassword)
    {
        var errors = new List<PasswordErrorResult>();

        if (plainPassword.ToIsNullOrEmpty())
        {
            errors.Add(PasswordErrorResult.RequiredValue);
        }
        else if (PasswordSettings != null)
        {
            if (PasswordSettings.RequireDigit == true && !plainPassword.ToIsContainsDigit())
            {
                errors.Add(PasswordErrorResult.RequireDigit);
            }

            if (PasswordSettings.RequiredMinLength.HasValue && plainPassword.ToIsLess(PasswordSettings.RequiredMinLength.Value))
            {
                errors.Add(PasswordErrorResult.RequiredMinLength);
            }

            if (PasswordSettings.RequiredMaxLength.HasValue && plainPassword!.Length > PasswordSettings.RequiredMaxLength.Value)
            {
                errors.Add(PasswordErrorResult.RequiredMaxLength);
            }

            if (PasswordSettings.RequiredUniqueChars == true && !plainPassword.ToIsContainsUniqueChars())
            {
                errors.Add(PasswordErrorResult.RequiredUniqueChars);
            }

            if (PasswordSettings.RequireEspecialChars == true && !plainPassword.ToIsContainsEspecialChars())
            {
                errors.Add(PasswordErrorResult.RequireEspecialChars);
            }

            if (PasswordSettings.RequireLowercase == true && !plainPassword.ToIsLowercase())
            {
                errors.Add(PasswordErrorResult.RequireLowercase);
            }

            if (PasswordSettings.RequireUppercase == true && !plainPassword.ToIsUppercase())
            {
                errors.Add(PasswordErrorResult.RequireUppercase);
            }
        }

        return errors.AsReadOnly();
    }

    #region Private

    private static uint ReadNetworkByteOrder(byte[] buffer, int offset)
        => BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(offset, 4));

    private static void WriteNetworkByteOrder(byte[] buffer, int offset, uint value)
        => BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(offset, 4), value);

    private static char ToRandomChar(string chars) => chars[RandomNumberGenerator.GetInt32(chars.Length)];

    /// <summary>
    /// Elige al azar, sin repetir, caracteres de <paramref name="chars"/> que no estén en <paramref name="used"/>.
    /// Si no hay bastantes, devuelve todos los disponibles.
    /// </summary>
    /// <param name="chars">Caracteres entre los que elegir.</param>
    /// <param name="length">Cantidad de caracteres que se quieren.</param>
    /// <param name="used">Caracteres que ya tiene la contraseña.</param>
    /// <returns>Los caracteres elegidos.</returns>
    private static char[] ToRandomUnique(string chars, int length, List<char> used)
    {
        var available = chars.Distinct().Where(x => !used.Contains(x)).ToArray();

        var count = Math.Clamp(length, 0, available.Length);

        for (var i = 0; i < count; i++)
        {
            var j = RandomNumberGenerator.GetInt32(i, available.Length);

            (available[i], available[j]) = (available[j], available[i]);
        }

        return available.Take(count).ToArray();
    }

    private static byte[] CreateSalt(int saltLength)
    {
        byte[] randomBytes = new byte[saltLength];

        using var generator = RandomNumberGenerator.Create();

        generator.GetBytes(randomBytes);

        return randomBytes;
    }

    // Con el mínimo por encima del máximo, ninguna contraseña cumple: Create rechazaría todas y CreateRandom daría null.
    private void ThrowIfMinGreaterThanMax()
        => Shared.Util.Verify.ToThrowIf(
            $"{nameof(PasswordSettings.RequiredMinLength)} ({PasswordSettings.RequiredMinLength}) no puede ser mayor que {nameof(PasswordSettings.RequiredMaxLength)} ({PasswordSettings.RequiredMaxLength}).",
            () => PasswordSettings.RequiredMinLength > PasswordSettings.RequiredMaxLength);

    private string CreatePassword(string plainPassword)
    {
        var settings = PasswordSettings.EncryptionSettings;

        var salt = CreateSalt(settings.SaltLength!.Value);

        var subkey = KeyDerivation.Pbkdf2(plainPassword, salt, settings.KeyDerivationAlgorithm!.Value.ToEnum<KeyDerivationPrf>(), settings.IterCount!.Value, settings.SaltLength!.Value);

        var outputBytes = new byte[settings.HeaderByteLength!.Value + salt.Length + subkey.Length];

        outputBytes[0] = settings.FormatMarker!.Value;

        WriteNetworkByteOrder(outputBytes, 1, (uint)settings.KeyDerivationAlgorithm!.Value);
        WriteNetworkByteOrder(outputBytes, 5, (uint)settings.IterCount!.Value);
        WriteNetworkByteOrder(outputBytes, 9, (uint)settings.SaltLength!.Value);

        Buffer.BlockCopy(salt, 0, outputBytes, settings.HeaderByteLength!.Value, salt.Length);
        Buffer.BlockCopy(subkey, 0, outputBytes, settings.HeaderByteLength!.Value + settings.SaltLength!.Value, subkey.Length);

        return Convert.ToBase64String(outputBytes);
    }

    private bool VerifyPassword(string? hashedPassword, string? plainPassword)
    {
        if (plainPassword.ToIsNullOrEmpty() || !TryReadHash(hashedPassword, out var prf, out var iterCount, out var salt, out var expectedSubkey))
        {
            return false;
        }

        // El algoritmo y las iteraciones salen de la cabecera del propio hash, no de la configuración,
        // para que un hash guardado se siga verificando aunque la configuración cambie.
        var actualSubkey = KeyDerivation.Pbkdf2(plainPassword, salt, prf, iterCount, expectedSubkey.Length);

        // Comparación en tiempo constante, para no dar pistas por el tiempo de respuesta.
        return CryptographicOperations.FixedTimeEquals(actualSubkey, expectedSubkey);
    }

    /// <summary>
    /// Lee la cabecera de un hash creado por <see cref="Create"/>: marca de formato, algoritmo, iteraciones
    /// y longitud de la sal, seguidos de la sal y de la clave derivada, que mide lo mismo que la sal.
    /// </summary>
    /// <param name="hashedPassword">Hash en base64.</param>
    /// <param name="prf">Algoritmo leído de la cabecera.</param>
    /// <param name="iterCount">Iteraciones leídas de la cabecera.</param>
    /// <param name="salt">Sal del hash.</param>
    /// <param name="subkey">Clave derivada guardada en el hash.</param>
    /// <returns>false si el hash es nulo, vacío o está mal formado.</returns>
    private bool TryReadHash(string? hashedPassword, out KeyDerivationPrf prf, out int iterCount, out byte[] salt, out byte[] subkey)
    {
        prf = default;
        iterCount = 0;
        salt = Array.Empty<byte>();
        subkey = Array.Empty<byte>();

        if (hashedPassword.ToIsNullOrEmpty())
        {
            return false;
        }

        byte[] decoded;

        try
        {
            decoded = Convert.FromBase64String(hashedPassword);
        }
        catch (FormatException)
        {
            return false;
        }

        var settings = PasswordSettings.EncryptionSettings;

        var headerLength = settings.HeaderByteLength!.Value;

        // La cabecera lleva la marca y tres enteros de 4 bytes (algoritmo, iteraciones y sal): 13 bytes como mínimo.
        if (headerLength < MinHeaderByteLength || decoded.Length < headerLength || decoded[0] != settings.FormatMarker!.Value)
        {
            return false;
        }

        var prfRead = ReadNetworkByteOrder(decoded, 1);
        var iterCountRead = ReadNetworkByteOrder(decoded, 5);
        var saltLengthRead = ReadNetworkByteOrder(decoded, 9);

        // Un algoritmo desconocido, unas iteraciones fuera de rango o una sal vacía o demasiado larga son un hash mal formado.
        if (prfRead > 2 || iterCountRead == 0 || iterCountRead > MaxIterCount || saltLengthRead == 0 || saltLengthRead > MaxSaltLength)
        {
            return false;
        }

        // La clave derivada mide lo mismo que la sal (así la escribe CreatePassword): un hash cortado o alargado no vale.
        if ((long)decoded.Length - headerLength != 2L * saltLengthRead)
        {
            return false;
        }

        prf = (KeyDerivationPrf)prfRead;
        iterCount = (int)iterCountRead;
        salt = decoded.AsSpan(headerLength, (int)saltLengthRead).ToArray();
        subkey = decoded.AsSpan(headerLength + (int)saltLengthRead).ToArray();

        return true;
    }

    #endregion Private
}