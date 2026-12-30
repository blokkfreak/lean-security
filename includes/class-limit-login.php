<?php
/**
 * Limit Login Attempts via WordPress Transients.
 *
 * @package CaroMate\LeanSecurity
 */

namespace CaroMate\LeanSecurity;

use WP_Error;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Begrenzt fehlgeschlagene Anmeldeversuche je IP-Adresse über einen begrenzten Tracker.
 */
class Limit_Login {

	/**
	 * Maximal gespeicherte IP-Einträge zum Schutz vor Datenbank-Aufblähung.
	 */
	private const MAX_TRACKED_IPS = 500;

	/**
	 * Transient-Schlüssel für den gemeinsamen Login-Tracker.
	 */
	private const TRACKER_KEY = 'lean_sec_login_tracker';

	/**
	 * Erlaubte Fehlversuche vor Sperre.
	 *
	 * @var int
	 */
	private static $max_attempts = 5;

	/**
	 * Sperrdauer in Minuten.
	 *
	 * @var int
	 */
	private static $lockout_duration = 15;

	/**
	 * Registriert die Hooks für die Login-Begrenzung.
	 *
	 * @param int $max_attempts     Maximale Fehlversuche.
	 * @param int $lockout_duration Sperrdauer in Minuten.
	 */
	public static function init( int $max_attempts, int $lockout_duration ): void {
		self::$max_attempts     = max( 1, $max_attempts );
		self::$lockout_duration = max( 1, $lockout_duration );

		// Priorität 5 greift vor dem Passwort-Hashing im WordPress-Core (Priorität 20).
		add_filter( 'authenticate', array( __CLASS__, 'check_lockout' ), 5, 3 );
		add_action( 'wp_login_failed', array( __CLASS__, 'handle_failed_login' ), 10, 2 );
		add_action( 'wp_login', array( __CLASS__, 'handle_successful_login' ), 10, 2 );
	}

	/**
	 * Ermittelt die Client-IP (Standard: REMOTE_ADDR; Filter für vertrauenswürdige Proxys).
	 *
	 * @return string
	 */
	public static function get_client_ip(): string {
		$raw_ip = isset( $_SERVER['REMOTE_ADDR'] ) && is_string( $_SERVER['REMOTE_ADDR'] )
			? trim( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) )
			: '';

		$ip = apply_filters( 'lean_security_client_ip', $raw_ip );
		if ( ! is_string( $ip ) || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return '0.0.0.0';
		}

		return $ip;
	}

	/**
	 * Liefert einen gesalzenen Hash der IP-Adresse.
	 *
	 * @return string
	 */
	private static function get_ip_hash(): string {
		return substr( wp_hash( self::get_client_ip(), 'nonce' ), 0, 32 );
	}

	/**
	 * Lädt und bereinigt den gemeinsamen Tracker.
	 *
	 * @return array<string, array{fails:int, fails_until:int, locked_until:int}>
	 */
	private static function get_tracker(): array {
		$tracker = get_transient( self::TRACKER_KEY );
		if ( ! is_array( $tracker ) ) {
			return array();
		}

		$now = time();
		foreach ( $tracker as $hash => $entry ) {
			if ( ! is_array( $entry ) ) {
				unset( $tracker[ $hash ] );
				continue;
			}
			$fails_until  = (int) ( $entry['fails_until'] ?? 0 );
			$locked_until = (int) ( $entry['locked_until'] ?? 0 );
			if ( $fails_until <= $now && $locked_until <= $now ) {
				unset( $tracker[ $hash ] );
			}
		}

		return $tracker;
	}

	/**
	 * Speichert den Tracker mit fester Obergrenze für IP-Einträge.
	 *
	 * @param array<string, array{fails:int, fails_until:int, locked_until:int}> $tracker Tracker-Daten.
	 */
	private static function save_tracker( array $tracker ): void {
		if ( count( $tracker ) > self::MAX_TRACKED_IPS ) {
			$tracker = array_slice( $tracker, -self::MAX_TRACKED_IPS, null, true );
		}

		if ( empty( $tracker ) ) {
			delete_transient( self::TRACKER_KEY );
			return;
		}

		$ttl = max( HOUR_IN_SECONDS, self::$lockout_duration * MINUTE_IN_SECONDS );
		set_transient( self::TRACKER_KEY, $tracker, $ttl );
	}

	/**
	 * Prüft vor der Passwortprüfung, ob die IP gesperrt ist.
	 *
	 * @param mixed $user     Bisheriges Authentifizierungsergebnis.
	 * @param mixed $username Benutzername oder E-Mail-Adresse.
	 * @param mixed $password Passwort.
	 * @return mixed
	 */
	public static function check_lockout( $user, $username, $password ) {
		if ( ( ! is_string( $username ) || '' === $username ) && ( ! is_string( $password ) || '' === $password ) ) {
			return $user;
		}

		$tracker      = self::get_tracker();
		$ip_hash      = self::get_ip_hash();
		$locked_until = (int) ( $tracker[ $ip_hash ]['locked_until'] ?? 0 );

		if ( $locked_until > time() ) {
			$remaining_minutes = max( 1, (int) ceil( ( $locked_until - time() ) / 60 ) );

			return new WP_Error(
				'lean_security_locked',
				sprintf(
					/* translators: %d: Verbleibende Minuten */
					__( 'Zu viele fehlgeschlagene Anmeldeversuche. Diese IP-Adresse ist für weitere %d Minuten gesperrt.', 'lean-security' ),
					$remaining_minutes
				)
			);
		}

		return $user;
	}

	/**
	 * Registriert Fehlversuche und setzt bei Überschreitung die Sperre.
	 *
	 * @param mixed $username Übergebener Benutzername.
	 * @param mixed $error    Optionales WP_Error-Objekt (seit WP 5.4).
	 */
	public static function handle_failed_login( $username, $error = null ): void {
		if ( $error instanceof WP_Error && 'lean_security_locked' === $error->get_error_code() ) {
			return;
		}

		$now     = time();
		$tracker = self::get_tracker();
		$ip_hash = self::get_ip_hash();
		$entry   = $tracker[ $ip_hash ] ?? array(
			'fails'        => 0,
			'fails_until'  => 0,
			'locked_until' => 0,
		);

		if ( (int) ( $entry['locked_until'] ?? 0 ) > $now ) {
			return;
		}

		$fails = ( (int) ( $entry['fails_until'] ?? 0 ) > $now ) ? (int) ( $entry['fails'] ?? 0 ) + 1 : 1;

		if ( $fails >= self::$max_attempts ) {
			$tracker[ $ip_hash ] = array(
				'fails'        => 0,
				'fails_until'  => 0,
				'locked_until' => $now + ( self::$lockout_duration * MINUTE_IN_SECONDS ),
			);
		} else {
			$tracker[ $ip_hash ] = array(
				'fails'        => $fails,
				'fails_until'  => $now + HOUR_IN_SECONDS,
				'locked_until' => 0,
			);
		}

		self::save_tracker( $tracker );
	}

	/**
	 * Setzt den Zähler nach erfolgreichem Login zurück.
	 *
	 * @param string   $user_login Benutzername.
	 * @param \WP_User $user       Benutzerobjekt.
	 */
	public static function handle_successful_login( string $user_login, $user ): void { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- WordPress wp_login Hook-Signatur.
		$tracker = self::get_tracker();
		$ip_hash = self::get_ip_hash();

		if ( isset( $tracker[ $ip_hash ] ) ) {
			unset( $tracker[ $ip_hash ] );
			self::save_tracker( $tracker );
		}
	}
}
