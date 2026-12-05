// -----------------------------------------------------------------------
// <copyright file="PasswordSettings.cs" company="Kitpymes">
// Copyright (c) Kitpymes. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project docs folder for full license information.
// </copyright>
// -----------------------------------------------------------------------

namespace Kitpymes.Core.Security.Password.Settings
{
    /*
       Clase de configuración PasswordSettings
       Contiene las propiedades para la configuración de la contraseña
    */

    /// <summary>
    /// Clase de configuración <c>PasswordSettings</c>.
    /// Contiene las propiedades para la configuración de la contraseña.
    /// </summary>
    /// <remarks>
    /// <para>En esta clase se pueden agregar todas las propiedades para la configuración de la contraseña.</para>
    /// </remarks>
    public class PasswordSettings
    {
        #region Default Values

        /// <summary>
        /// Valor por defecto que indica si esta habilitado el servicio.
        /// </summary>
        public const bool DefaultEnabled = false;

        /// <summary>
        /// Valor por defecto que indica si requiere como mínimo un número entre 0-9.
        /// </summary>
        public const bool DefaultRequireDigit = false;

        /// <summary>
        /// Valor por defecto que indica si requiere como mínimo un carácter en minúscula.
        /// </summary>
        public const bool DefaultRequireLowercase = false;

        /// <summary>
        /// Valor por defecto que indica si requiere como mínimo un carácter en mayúscula.
        /// </summary>
        public const bool DefaultRequireUppercase = false;

        /// <summary>
        /// Valor por defecto que indica si requiere como mínimo un carácter especial.
        /// </summary>
        public const bool DefaultRequireEspecialChars = false;

        /// <summary>
        /// Valor por defecto que indica si no se pueden repetir los caracteres.
        /// </summary>
        public const bool DefaultRequiredUniqueChars = false;

        /// <summary>
        /// Valor por defecto que indica si requiere una longitud mínima.
        /// </summary>
        public const int DefaultRequiredMinLength = 6;

        /// <summary>
        /// Valor por defecto de la longitud máxima.
        /// </summary>
        public const int DefaultRequiredMaxLength = 1024;

        #endregion Default Values

        private bool _enabled = DefaultEnabled;
        private bool _requireDigit = DefaultRequireDigit;
        private bool _requireLowercase = DefaultRequireLowercase;
        private bool _requireUppercase = DefaultRequireUppercase;
        private bool _requireEspecialChars = DefaultRequireEspecialChars;
        private bool _requiredUniqueChars = DefaultRequiredUniqueChars;
        private int _requiredMinLength = DefaultRequiredMinLength;
        private int _requiredMaxLength = DefaultRequiredMaxLength;

        /// <summary>
        /// Obtiene o establece un valor que indica si se habilita el servicio de contraseña.
        /// <para><strong>Default:</strong> <see cref="DefaultEnabled"/> = false.</para>
        /// </summary>
        public bool? Enabled
        {
            get => _enabled;
            set
            {
                if (value.HasValue)
                {
                    _enabled = value.Value;
                }
            }
        }

        /// <summary>
        /// Obtiene o establece un valor que indica si requiere como mínimo un número entre 0-9.
        /// <para><strong>Default:</strong> <see cref="DefaultRequireDigit"/> = false.</para>
        /// </summary>
        public bool? RequireDigit
        {
            get => _requireDigit;
            set
            {
                if (value.HasValue)
                {
                    _requireDigit = value.Value;
                }
            }
        }

        /// <summary>
        /// Obtiene o establece un valor que indica si requiere como mínimo un carácter en minúscula.
        /// <para><strong>Default:</strong> <see cref="DefaultRequireLowercase"/> = false.</para>
        /// </summary>
        public bool? RequireLowercase
        {
            get => _requireLowercase;
            set
            {
                if (value.HasValue)
                {
                    _requireLowercase = value.Value;
                }
            }
        }

        /// <summary>
        /// Obtiene o establece un valor que indica si requiere como mínimo un carácter en mayúscula.
        /// <para><strong>Default:</strong> <see cref="DefaultRequireUppercase"/> = false.</para>
        /// </summary>
        public bool? RequireUppercase
        {
            get => _requireUppercase;
            set
            {
                if (value.HasValue)
                {
                    _requireUppercase = value.Value;
                }
            }
        }

        /// <summary>
        /// Obtiene o establece un valor que indica si requiere como mínimo un carácter especial.
        /// <para><strong>Default:</strong> <see cref="DefaultRequireEspecialChars"/> = false.</para>
        /// </summary>
        public bool? RequireEspecialChars
        {
            get => _requireEspecialChars;
            set
            {
                if (value.HasValue)
                {
                    _requireEspecialChars = value.Value;
                }
            }
        }

        /// <summary>
        /// Obtiene o establece un valor que indica si no se pueden repetir los caracteres.
        /// <para><strong>Default:</strong> <see cref="DefaultRequiredUniqueChars"/> = false.</para>
        /// </summary>
        public bool? RequiredUniqueChars
        {
            get => _requiredUniqueChars;
            set
            {
                if (value.HasValue)
                {
                    _requiredUniqueChars = value.Value;
                }
            }
        }

        /// <summary>
        /// Obtiene o establece un valor que indica si requiere una longitud mínima.
        /// <para><strong>Default:</strong> <see cref="DefaultRequiredMinLength"/> = 6. Un valor menor que 1 se ignora.</para>
        /// </summary>
        public int? RequiredMinLength
        {
            get => _requiredMinLength;
            set
            {
                // Como WithRequiredMinLength, que no admite menos de 1: un 0 o un negativo (desde appsettings) se ignora.
                if (value.HasValue && value.Value >= 1)
                {
                    _requiredMinLength = value.Value;
                }
            }
        }

        /// <summary>
        /// Obtiene o establece la longitud máxima de la contraseña.
        /// <para><strong>Default:</strong> <see cref="DefaultRequiredMaxLength"/> = 1024. Un valor menor que 1 se ignora.</para>
        /// </summary>
        /// <remarks>
        /// <para>Lo comprueban Validate, Create y CreateRandom; Verify no, como el resto de la política, para no dejar fuera a quien
        /// ya tenía una contraseña más larga. No protege el inicio de sesión de una petición enorme: eso lo limita el servidor
        /// (el tamaño máximo de la petición). El coste de PBKDF2 casi no depende de la longitud (con .NET 10, de 117 ms con
        /// 64 caracteres a 135 ms con 10 millones, a 600 000 iteraciones).</para>
        /// </remarks>
        public int? RequiredMaxLength
        {
            get => _requiredMaxLength;
            set
            {
                if (value.HasValue && value.Value >= 1)
                {
                    _requiredMaxLength = value.Value;
                }
            }
        }

        /// <summary>
        /// Obtiene o establece las propiedades para la configuración de la encriptación.
        /// </summary>
        public EncryptionSettings EncryptionSettings { get; set; } = new EncryptionSettings();
    }
}
