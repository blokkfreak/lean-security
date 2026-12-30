<?php
/**
 * Zentrale Plugin-Klasse für Lean Security.
 *
 * @package CaroMate\LeanSecurity
 */

namespace CaroMate\LeanSecurity;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Initialisiert die aktivierten Sicherheits- und Härtungsmodule.
 */
class Plugin {

	/**
	 * Singleton-Instanz.
	 *
	 * @var Plugin|null
	 */
	private static $instance = null;

	/**
	 * Aktuelle Plugin-Optionen.
	 *
	 * @var array<string, mixed>
	 */
	private $options = array();

	/**
	 * Liefert die Plugin-Instanz.
	 *
	 * @return self
	 */
	public static function get_instance(): self {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Lädt Optionen und initialisiert aktive Module.
	 */
	private function __construct() {
		$this->options = self::get_options();
		$this->init_modules();
	}

	/**
	 * Retrieve saved options with sensible defaults (all off by default).
	 *
	 * @return array<string, mixed>
	 */
	public static function get_options(): array {
		$defaults = array(
			'limit_login_enabled'          => 0,
			'limit_login_max_attempts'     => 5,
			'limit_login_lockout_duration' => 15,
			'login_id_type'                => 'both', // Erlaubte Werte: both, username, email.
			'disable_file_edit'            => 0,
			'disable_app_passwords'        => 0,
			'remove_version_info'          => 0,
			'disable_comments'             => 0,
			'media_files_visibility'       => 0,
			'disable_gravatar'             => 0,
			'email_obfuscator'             => 0,
			'hidden_menus'                 => array(),
		);

		$saved = get_option( LEAN_SECURITY_OPTION_KEY, array() );
		if ( ! is_array( $saved ) ) {
			$saved = array();
		}

		return array_merge( $defaults, $saved );
	}

	/**
	 * Initialize active modules.
	 */
	private function init_modules(): void {
		// Admin-Bereich.
		if ( is_admin() ) {
			Admin::init();
		}

		// Selbstgehosteter Plugin-Updater (nur im Backend, WP-Cron oder WP-CLI).
		if ( is_admin() || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			new Updater( LEAN_SECURITY_FILE, 'lean-security', LEAN_SECURITY_VERSION, LEAN_SECURITY_UPDATE_URL );
		}

		// Menüanpassung (nur im Backend aktiv).
		if ( is_admin() && ! empty( $this->options['hidden_menus'] ) ) {
			Menu::init( (array) $this->options['hidden_menus'] );
		}

		// Limit Login Attempts.
		if ( ! empty( $this->options['limit_login_enabled'] ) ) {
			Limit_Login::init(
				(int) $this->options['limit_login_max_attempts'],
				(int) $this->options['limit_login_lockout_duration']
			);
		}

		// Systemhärtung & Login-ID.
		Hardening::init(
			$this->options['login_id_type'] ?? 'both',
			! empty( $this->options['disable_file_edit'] ),
			! empty( $this->options['disable_app_passwords'] ),
			! empty( $this->options['remove_version_info'] )
		);

		// Kommentare deaktivieren.
		if ( ! empty( $this->options['disable_comments'] ) ) {
			Comments::init();
		}

		// Mediensichtbarkeit einschränken.
		if ( ! empty( $this->options['media_files_visibility'] ) ) {
			Media::init();
		}

		// Datenschutz & E-Mail-Verschleierung.
		Privacy::init(
			! empty( $this->options['disable_gravatar'] ),
			! empty( $this->options['email_obfuscator'] )
		);
	}
}
