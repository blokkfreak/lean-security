<?php
/**
 * Systemhärtung und Login-Einschränkungen.
 *
 * @package CaroMate\LeanSecurity
 */

namespace CaroMate\LeanSecurity;

use WP_Error;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Härtet Login-Regeln, Dateieditor, Anwendungspasswörter und Versions-Header.
 */
class Hardening {

	/**
	 * Initialisiert die aktiven Härtungsmaßnahmen.
	 *
	 * @param string $login_id_type         Erlaubte Kennung ('both', 'username', 'email').
	 * @param bool   $disable_file_edit     Dateieditor deaktivieren.
	 * @param bool   $disable_app_passwords Application Passwords deaktivieren.
	 * @param bool   $remove_version_info   Versions-Header und ?ver= entfernen.
	 */
	public static function init( string $login_id_type, bool $disable_file_edit, bool $disable_app_passwords, bool $remove_version_info ): void {
		// Priorität 10 greift vor dem Passwort-Check (Priorität 20).
		if ( 'both' !== $login_id_type ) {
			add_filter(
				'authenticate',
				function ( $user, $username ) use ( $login_id_type ) {
					if ( ! is_string( $username ) || '' === $username || is_wp_error( $user ) ) {
						return $user;
					}

					$invalid_username = ( 'username' === $login_id_type && is_email( $username ) );
					$invalid_email    = ( 'email' === $login_id_type && ! is_email( $username ) );

					if ( $invalid_username || $invalid_email ) {
						return new WP_Error(
							'lean_security_invalid_login_id',
							__( 'Die Anmeldung mit diesen Zugangsdaten ist nicht erlaubt.', 'lean-security' )
						);
					}

					return $user;
				},
				10,
				2
			);
		}

		// Theme- und Plugin-Editor im Admin sperren.
		if ( $disable_file_edit && ! defined( 'DISALLOW_FILE_EDIT' ) ) {
			define( 'DISALLOW_FILE_EDIT', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- WordPress-Core-Konstante.
		}

		// Application Passwords deaktivieren.
		if ( $disable_app_passwords ) {
			add_filter( 'wp_is_application_passwords_available', '__return_false' );
		}

		// Versions-Fingerprinting und veraltete Discovery-Header entfernen.
		if ( $remove_version_info ) {
			remove_action( 'wp_head', 'wp_generator' );
			remove_action( 'wp_head', 'rsd_link' );
			remove_action( 'wp_head', 'wlwmanifest_link' );
			add_filter( 'the_generator', '__return_empty_string' );
			add_filter( 'style_loader_src', array( __CLASS__, 'remove_ver_query_arg' ), 15 );
			add_filter( 'script_loader_src', array( __CLASS__, 'remove_ver_query_arg' ), 15 );
		}
	}

	/**
	 * Entfernt den ?ver=-Parameter aus Skript- und Style-URLs.
	 *
	 * @param mixed $src Asset-URL.
	 * @return mixed
	 */
	public static function remove_ver_query_arg( $src ) {
		if ( ! is_string( $src ) || '' === $src ) {
			return $src;
		}

		if ( false !== strpos( $src, 'ver=' ) ) {
			$src = remove_query_arg( 'ver', $src );
		}

		return $src;
	}
}
