// -----------------------------------------------------------------------
// <copyright file="PasswordOptions.cs" company="Kitpymes">
// Copyright (c) Kitpymes. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project docs folder for full license information.
// </copyright>
// -----------------------------------------------------------------------

namespace Kitpymes.Core.Security.Password.Settings;

using Kitpymes.Core.Shared.Extensions;

/*
   Clase de configuración PasswordOptions
   Contiene las propiedades para la configuración de la contraseña
*/

/// <summary>
/// Clase de configuración <c>PasswordOptions</c>.
/// Contiene las propiedades para la configuración de la contraseña.
/// </summary>
/// <remarks>
/// <para>En esta clase se pueden agregar todas las propiedades para la configuración de la contraseña.</para>
/// </remarks>
public class PasswordOptions
{
    /// <summary>
    /// Obtiene la configuración de la contraseña.
    /// </summary>
    public PasswordSettings PasswordSettings { get; private set; } = new PasswordSettings();

    /// <summary>
    /// Obtiene o establece un valor que indica el servicio esta habilitado.
    /// </summary>
    /// <param name="enabled">Habilita o desabilita.</param>
    /// <returns>PasswordOptions.</returns>
    public PasswordOptions WithEnabled(bool enabled = true)
    {
        PasswordSettings.Enabled = enabled;

        return this;
    }

    /// <summary>
    /// Obtiene o establece un valor que indica si requiere como mínimo un número entre 0-9.
    /// </summary>
    /// <param name="requireDigit">Si requiere algún digito decimal.</param>
    /// <returns>PasswordOptions.</returns>
    public PasswordOptions WithRequireDigit(bool requireDigit = true)
    {
        PasswordSettings.RequireDigit = requireDigit;

        return this;
    }

    /// <summary>
    /// Obtiene o establece un valor que indica si requiere como mínimo un carácter en minúscula.
    /// </summary>
    /// <param name="requireLowercase">Si requiere algún carácter en minúscula.</param>
    /// <returns>PasswordOptions.</returns>
    public PasswordOptions WithRequireLowercase(bool requireLowercase = true)
    {
        PasswordSettings.RequireLowercase = requireLowercase;

        return this;
    }

    /// <summary>
    /// Obtiene o establece un valor que indica si requiere como mínimo un carácter en mayúscula.
    /// </summary>
    /// <param name="requireUppercase">Si requiere algún carácter en mayúscula.</param>
    /// <returns>PasswordOptions.</returns>
    public PasswordOptions WithRequireUppercase(bool requireUppercase = true)
    {
        PasswordSettings.RequireUppercase = requireUppercase;

        return this;
    }

    /// <summary>
    /// Obtiene o establece un valor que indica si requiere como mínimo un carácter especial.
    /// </summary>
    /// <param name="requireEspecialChars">Si requiere algún carácter especial.</param>
    /// <returns>PasswordOptions.</returns>
    public PasswordOptions WithRequireEspecialCharacters(bool requireEspecialChars = true)
    {
        PasswordSettings.RequireEspecialChars = requireEspecialChars;

        return this;
    }

    /// <summary>
    /// Obtiene o establece un valor que indica si no se pueden repetir los caracteres.
    /// </summary>
    /// <param name="requiredUniqueChars">Si requiere que no se repitan los caracteres.</param>
    /// <returns>PasswordOptions.</returns>
    public PasswordOptions WithRequiredUniqueChars(bool requiredUniqueChars = true)
    {
        PasswordSettings.RequiredUniqueChars = requiredUniqueChars;

        return this;
    }

    /// <summary>
    /// Obtiene o establece un valor que indica si requiere una longitud mínima.
    /// </summary>
    /// <param name="requiredMinLength">Si requiere una longitud mínima.</param>
    /// <returns>PasswordOptions | ArgumentException: si requiredMinLength es menor que 1.</returns>
    public PasswordOptions WithRequiredMinLength(int requiredMinLength = PasswordSettings.DefaultRequiredMinLength)
    {
        PasswordSettings.RequiredMinLength = requiredMinLength.ToThrowIfLess(1);

        return this;
    }

    /// <summary>
    /// Establece la longitud máxima de la contraseña.
    /// </summary>
    /// <param name="requiredMaxLength">Longitud máxima.</param>
    /// <returns>PasswordOptions | SharedException: si requiredMaxLength es menor que 1.</returns>
    public PasswordOptions WithRequiredMaxLength(int requiredMaxLength = PasswordSettings.DefaultRequiredMaxLength)
    {
        PasswordSettings.RequiredMaxLength = requiredMaxLength.ToThrowIfLess(1);

        return this;
    }
}
