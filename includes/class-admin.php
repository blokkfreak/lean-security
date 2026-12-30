<?php
/**
 * Admin-Oberfläche und Einstellungsverwaltung für Lean Security.
 *
 * @package CaroMate\LeanSecurity
 */

namespace CaroMate\LeanSecurity;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * CaroMate. Admin-Oberfläche und Einstellungsverwaltung
 */
class Admin {

	/**
	 * Erfasste Admin-Menüpunkte vor dem Ausblenden.
	 *
	 * @var array<string, array{title:string, icon:string}>
	 */
	private static array $captured_menus = array();

	/**
	 * Registriert Admin-Hooks.
	 */
	public static function init(): void {
		add_action( 'admin_menu', array( __CLASS__, 'register_menu' ) );
		add_action( 'admin_menu', array( __CLASS__, 'capture_admin_menus' ), 9990 );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue_assets' ) );
		add_action( 'admin_post_caromate_lean_security_save', array( __CLASS__, 'save_options' ) );
	}

	/**
	 * Registriert die Einstellungsseite im Admin-Menü.
	 */
	public static function register_menu(): void {
		add_menu_page(
			'Lean Security',
			'Lean Security',
			'manage_options',
			'lean-security',
			array( __CLASS__, 'render_page' ),
			'dashicons-shield-alt',
			80
		);
	}

	/**
	 * Lädt das Admin-Stylesheet auf der Einstellungsseite.
	 *
	 * @param string $hook Aktueller Admin-Screen-Hook.
	 */
	public static function enqueue_assets( string $hook ): void {
		if ( false === strpos( $hook, 'lean-security' ) ) {
			return;
		}

		wp_enqueue_style(
			'caromate-lean-security-admin',
			LEAN_SECURITY_URL . 'assets/admin.css',
			array(),
			LEAN_SECURITY_VERSION
		);
	}

	/**
	 * Validiert und speichert die Plugin-Einstellungen.
	 */
	public static function save_options(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Keine ausreichenden Berechtigungen.', 'lean-security' ) );
		}

		check_admin_referer( 'caromate_lean_security_save', 'caromate_nonce' );

		$raw = array();
		if ( isset( $_POST['lean_sec'] ) && is_array( $_POST['lean_sec'] ) ) {
			$raw = wp_unslash( $_POST['lean_sec'] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Einzelne Felder werden direkt darunter bereinigt.
		}

		$clean = array(
			'limit_login_enabled'          => ! empty( $raw['limit_login_enabled'] ) ? 1 : 0,
			'limit_login_max_attempts'     => max( 1, min( 50, (int) ( $raw['limit_login_max_attempts'] ?? 5 ) ) ),
			'limit_login_lockout_duration' => max( 1, min( 1440, (int) ( $raw['limit_login_lockout_duration'] ?? 15 ) ) ),
			'login_id_type'                => in_array( $raw['login_id_type'] ?? '', array( 'both', 'username', 'email' ), true ) ? $raw['login_id_type'] : 'both',
			'disable_file_edit'            => ! empty( $raw['disable_file_edit'] ) ? 1 : 0,
			'disable_app_passwords'        => ! empty( $raw['disable_app_passwords'] ) ? 1 : 0,
			'remove_version_info'          => ! empty( $raw['remove_version_info'] ) ? 1 : 0,
			'disable_comments'             => ! empty( $raw['disable_comments'] ) ? 1 : 0,
			'media_files_visibility'       => ! empty( $raw['media_files_visibility'] ) ? 1 : 0,
			'disable_gravatar'             => ! empty( $raw['disable_gravatar'] ) ? 1 : 0,
			'email_obfuscator'             => ! empty( $raw['email_obfuscator'] ) ? 1 : 0,
			'hidden_menus'                 => isset( $raw['hidden_menus'] ) && is_array( $raw['hidden_menus'] ) ? array_values( array_filter( array_map( 'sanitize_text_field', $raw['hidden_menus'] ), static fn( $s ) => ! empty( $s ) && 'lean-security' !== $s ) ) : array(),
		);

		update_option( LEAN_SECURITY_OPTION_KEY, $clean );

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'             => 'lean-security',
					'settings-updated' => 'true',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Rendert die Einstellungsseite.
	 */
	public static function render_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Keine ausreichenden Berechtigungen.', 'lean-security' ) );
		}

		$opts    = Plugin::get_options();
		$updated = isset( $_GET['settings-updated'] ) && 'true' === $_GET['settings-updated']; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Reine Statusmeldung nach Redirect.
		?>
		<!-- Dicker grüner Header-Balken über die gesamte Breite nach Novamira-Vorbild -->
		<div class="caromate-admin-header-bar">
			<h1 class="caromate-admin-brand">
				Lean Security
			</h1>
			<div class="caromate-admin-by">
				by CaroMate<span class="dot"></span>
			</div>
		</div>

		<div class="wrap caromate-wrap">
			<?php if ( $updated ) : ?>
				<div class="notice notice-success is-dismissible" style="margin: 0 0 20px 0;">
					<p><?php esc_html_e( 'Einstellungen erfolgreich gespeichert.', 'lean-security' ); ?></p>
				</div>
			<?php endif; ?>

			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="caromate_lean_security_save">
				<?php wp_nonce_field( 'caromate_lean_security_save', 'caromate_nonce' ); ?>

				<!-- Bereich 1: Login & Brute-Force -->
				<div class="caromate-card">
					<div class="caromate-card-header">
						<h2><?php esc_html_e( 'Anmeldung & Brute-Force-Schutz', 'lean-security' ); ?><span class="dot"></span></h2>
					</div>
					<div class="caromate-card-body">
						<!-- Limit Login Attempts -->
						<div class="caromate-row">
							<div class="caromate-info">
								<label class="caromate-label" for="limit_login_enabled"><?php esc_html_e( 'Fehlgeschlagene Anmeldeversuche begrenzen', 'lean-security' ); ?></label>
								<p class="caromate-desc">
									<?php esc_html_e( 'Sperrt IP-Adressen nach wiederholten Fehlversuchen temporär via Transients (Standard: REMOTE_ADDR; hinter Proxys/CDN den Filter lean_security_client_ip nutzen).', 'lean-security' ); ?>
								</p>
								<div class="caromate-subfields">
									<div class="caromate-subfield-item">
										<span><?php esc_html_e( 'Max. Fehlversuche:', 'lean-security' ); ?></span>
										<input type="number" name="lean_sec[limit_login_max_attempts]" value="<?php echo esc_attr( $opts['limit_login_max_attempts'] ); ?>" min="1" max="50" style="width: 70px;">
									</div>
									<div class="caromate-subfield-item">
										<span><?php esc_html_e( 'Sperrdauer (Minuten):', 'lean-security' ); ?></span>
										<input type="number" name="lean_sec[limit_login_lockout_duration]" value="<?php echo esc_attr( $opts['limit_login_lockout_duration'] ); ?>" min="1" max="1440" style="width: 80px;">
									</div>
								</div>
							</div>
							<label class="caromate-switch">
								<input type="checkbox" id="limit_login_enabled" name="lean_sec[limit_login_enabled]" value="1" <?php checked( $opts['limit_login_enabled'], 1 ); ?>>
								<span class="caromate-slider"></span>
							</label>
						</div>

						<!-- Login ID Type -->
						<div class="caromate-row">
							<div class="caromate-info">
								<label class="caromate-label" for="login_id_type"><?php esc_html_e( 'Erlaubte Anmeldekennung', 'lean-security' ); ?></label>
								<p class="caromate-desc">
									<?php esc_html_e( 'Einschränkung auf Benutzername oder E-Mail-Adresse verkleinert die Angriffsfläche bei Credential-Stuffing.', 'lean-security' ); ?>
								</p>
							</div>
							<div>
								<select id="login_id_type" name="lean_sec[login_id_type]">
									<option value="both" <?php selected( $opts['login_id_type'], 'both' ); ?>><?php esc_html_e( 'Beide erlaubt (Standard)', 'lean-security' ); ?></option>
									<option value="username" <?php selected( $opts['login_id_type'], 'username' ); ?>><?php esc_html_e( 'Nur Benutzername', 'lean-security' ); ?></option>
									<option value="email" <?php selected( $opts['login_id_type'], 'email' ); ?>><?php esc_html_e( 'Nur E-Mail-Adresse', 'lean-security' ); ?></option>
								</select>
							</div>
						</div>
					</div>
				</div>

				<!-- Bereich 2: Systemhärtung -->
				<div class="caromate-card">
					<div class="caromate-card-header">
						<h2><?php esc_html_e( 'Systemhärtung & Angriffsflächenreduktion', 'lean-security' ); ?><span class="dot"></span></h2>
					</div>
					<div class="caromate-card-body">
						<!-- Theme/Plugin Editor -->
						<div class="caromate-row">
							<div class="caromate-info">
								<label class="caromate-label" for="disable_file_edit"><?php esc_html_e( 'Dateieditor für Themes und Plugins deaktivieren', 'lean-security' ); ?></label>
								<p class="caromate-desc">
									<?php esc_html_e( 'Setzt DISALLOW_FILE_EDIT. Verhindert direkte PHP-Bearbeitungen über das WordPress-Dashboard bei kompromittierten Admin-Konten.', 'lean-security' ); ?>
								</p>
							</div>
							<label class="caromate-switch">
								<input type="checkbox" id="disable_file_edit" name="lean_sec[disable_file_edit]" value="1" <?php checked( $opts['disable_file_edit'], 1 ); ?>>
								<span class="caromate-slider"></span>
							</label>
						</div>

						<!-- Application Passwords -->
						<div class="caromate-row">
							<div class="caromate-info">
								<label class="caromate-label" for="disable_app_passwords"><?php esc_html_e( 'Anwendungspasswörter deaktivieren', 'lean-security' ); ?></label>
								<p class="caromate-desc">
									<?php esc_html_e( 'Schaltet Application Passwords ab, um unbefugte API-Authentifizierungen dauerhaft zu unterbinden.', 'lean-security' ); ?>
								</p>
							</div>
							<label class="caromate-switch">
								<input type="checkbox" id="disable_app_passwords" name="lean_sec[disable_app_passwords]" value="1" <?php checked( $opts['disable_app_passwords'], 1 ); ?>>
								<span class="caromate-slider"></span>
							</label>
						</div>

						<!-- Versions-Fingerprinting -->
						<div class="caromate-row">
							<div class="caromate-info">
								<label class="caromate-label" for="remove_version_info"><?php esc_html_e( 'Versions-Fingerprinting und Discovery-Header entfernen', 'lean-security' ); ?></label>
								<p class="caromate-desc">
									<?php esc_html_e( 'Entfernt den generator-Meta-Tag, RSD/WLW-Header sowie ?ver= Versionsparameter (deaktiviert automatisches Cache-Busting bei Updates).', 'lean-security' ); ?>
								</p>
							</div>
							<label class="caromate-switch">
								<input type="checkbox" id="remove_version_info" name="lean_sec[remove_version_info]" value="1" <?php checked( $opts['remove_version_info'], 1 ); ?>>
								<span class="caromate-slider"></span>
							</label>
						</div>
					</div>
				</div>

				<!-- Bereich 3: Bereinigung & Datenschutz -->
				<div class="caromate-card">
					<div class="caromate-card-header">
						<h2><?php esc_html_e( 'Bereinigung & Datenschutz (DSGVO)', 'lean-security' ); ?><span class="dot"></span></h2>
					</div>
					<div class="caromate-card-body">
						<!-- Kommentare deaktivieren -->
						<div class="caromate-row">
							<div class="caromate-info">
								<label class="caromate-label" for="disable_comments"><?php esc_html_e( 'Kommentare global deaktivieren', 'lean-security' ); ?></label>
								<p class="caromate-desc">
									<?php esc_html_e( 'Schließt Kommentarfelder, sperrt /wp-comments-post.php sowie Kommentar-Endpunkte in REST-API und XML-RPC.', 'lean-security' ); ?>
								</p>
							</div>
							<label class="caromate-switch">
								<input type="checkbox" id="disable_comments" name="lean_sec[disable_comments]" value="1" <?php checked( $opts['disable_comments'], 1 ); ?>>
								<span class="caromate-slider"></span>
							</label>
						</div>

						<!-- Mediensichtbarkeit -->
						<div class="caromate-row">
							<div class="caromate-info">
								<label class="caromate-label" for="media_files_visibility"><?php esc_html_e( 'Mediensichtbarkeit für Nicht-Administratoren beschränken', 'lean-security' ); ?></label>
								<p class="caromate-desc">
									<?php esc_html_e( 'Nicht-Administratoren sehen in der Mediathek (Liste, Modal und REST) ausschließlich ihre selbst hochgeladenen Dateien.', 'lean-security' ); ?>
								</p>
							</div>
							<label class="caromate-switch">
								<input type="checkbox" id="media_files_visibility" name="lean_sec[media_files_visibility]" value="1" <?php checked( $opts['media_files_visibility'], 1 ); ?>>
								<span class="caromate-slider"></span>
							</label>
						</div>

						<!-- Gravatar deaktivieren -->
						<div class="caromate-row">
							<div class="caromate-info">
								<label class="caromate-label" for="disable_gravatar"><?php esc_html_e( 'Gravatar vollständig deaktivieren', 'lean-security' ); ?></label>
								<p class="caromate-desc">
									<?php esc_html_e( 'Unterbindet alle externen Verbindungen zu gravatar.com (DSGVO-Schutz vor unkontrolliertem Datenabfluss).', 'lean-security' ); ?>
								</p>
							</div>
							<label class="caromate-switch">
								<input type="checkbox" id="disable_gravatar" name="lean_sec[disable_gravatar]" value="1" <?php checked( $opts['disable_gravatar'], 1 ); ?>>
								<span class="caromate-slider"></span>
							</label>
						</div>

						<!-- E-Mail-Verschleierung -->
						<div class="caromate-row">
							<div class="caromate-info">
								<label class="caromate-label" for="email_obfuscator"><?php esc_html_e( 'E-Mail-Adressen vor Spambots verschleiern', 'lean-security' ); ?></label>
								<p class="caromate-desc">
									<?php esc_html_e( 'Wandelt im Beitragsinhalt gefundene E-Mail-Adressen und Mailto-Links über antispambot() in HTML-Entitäten um.', 'lean-security' ); ?>
								</p>
							</div>
							<label class="caromate-switch">
								<input type="checkbox" id="email_obfuscator" name="lean_sec[email_obfuscator]" value="1" <?php checked( $opts['email_obfuscator'], 1 ); ?>>
								<span class="caromate-slider"></span>
							</label>
						</div>
					</div>
				</div>

				<!-- Bereich 4: Menüanpassung -->
				<div class="caromate-card">
					<div class="caromate-card-header">
						<h2><?php esc_html_e( 'WordPress-Adminmenü anpassen', 'lean-security' ); ?><span class="dot"></span></h2>
					</div>
					<div class="caromate-card-body">
						<div class="caromate-row" style="border-bottom: none; padding-bottom: 8px;">
							<div class="caromate-info">
								<label class="caromate-label"><?php esc_html_e( 'Menüeinträge in der Seitenleiste ausblenden', 'lean-security' ); ?></label>
								<p class="caromate-desc">
									<?php esc_html_e( 'Blendet ausgewählte Menüpunkte nur in der Seitenleiste aus (keine Zugriffskontrolle für direkte URL-Aufrufe). Die Einstellungsseite von Lean Security bleibt stets sichtbar.', 'lean-security' ); ?>
								</p>
							</div>
						</div>

						<div class="caromate-menu-grid">
							<?php
							$all_menus    = self::get_admin_menus();
							$hidden_menus = (array) ( $opts['hidden_menus'] ?? array() );
							foreach ( $all_menus as $slug => $data ) :
								$is_hidden = in_array( $slug, $hidden_menus, true );
								$icon_html = self::get_icon_html( $data['icon'] ?? '' );
								?>
								<label class="caromate-menu-item <?php echo $is_hidden ? 'is-hidden' : ''; ?>">
									<div class="caromate-menu-item-info">
										<?php echo $icon_html; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
										<span class="caromate-menu-title"><?php echo esc_html( $data['title'] ); ?></span>
									</div>
									<div class="caromate-menu-action">
										<input type="checkbox" name="lean_sec[hidden_menus][]" value="<?php echo esc_attr( $slug ); ?>" <?php checked( $is_hidden ); ?>>
										<span class="caromate-hide-text"><?php esc_html_e( 'Ausblenden', 'lean-security' ); ?></span>
									</div>
								</label>
							<?php endforeach; ?>
						</div>
					</div>
				</div>

				<!-- Speichern Button -->
				<div class="caromate-footer-actions">
					<button type="submit" class="button button-primary caromate-save-btn">
						<?php esc_html_e( 'Änderungen speichern', 'lean-security' ); ?>
					</button>
				</div>
			</form>
		</div>
		<?php
	}

	/**
	 * Formatiert das Menü-Icon für die Ausgabe.
	 *
	 * @param string|null $icon Icon-String (Dashicon, Data-URI oder URL).
	 * @return string
	 */
	public static function get_icon_html( ?string $icon ): string {
		if ( empty( $icon ) || 'none' === $icon || 'div' === $icon ) {
			return '';
		}

		if ( str_starts_with( $icon, 'dashicons-' ) ) {
			return '<span class="dashicons ' . sanitize_html_class( $icon ) . '" aria-hidden="true"></span>';
		}

		if ( str_starts_with( $icon, 'data:image/svg+xml;base64,' ) ) {
			if ( 1 === preg_match( '#^data:image/svg\+xml;base64,[A-Za-z0-9+/=]+$#', $icon ) ) {
				$escaped = esc_attr( $icon );
				return '<span class="caromate-menu-custom-icon caromate-menu-svg" style="-webkit-mask-image:url(\'' . $escaped . '\');mask-image:url(\'' . $escaped . '\');" aria-hidden="true"></span>';
			}
			return '';
		}

		// Nicht-Base64-Data-URIs aus Sicherheitsgründen verwerfen.
		if ( str_starts_with( $icon, 'data:' ) ) {
			return '';
		}

		$is_relative = str_starts_with( $icon, '/' ) && ! str_starts_with( $icon, '//' );
		$is_http     = str_starts_with( $icon, 'http://' ) || str_starts_with( $icon, 'https://' );
		if ( ! $is_relative && ! $is_http ) {
			return '';
		}

		$safe_url = $is_relative ? $icon : esc_url_raw( $icon, array( 'http', 'https' ) );
		if ( '' === $safe_url || 1 === preg_match( '/[\'"()\\\\\s;]/', $safe_url ) ) {
			return '';
		}

		$clean_url = strtok( $safe_url, '?' );
		if ( is_string( $clean_url ) && str_ends_with( strtolower( $clean_url ), '.svg' ) ) {
			$escaped = esc_attr( $safe_url );
			return '<span class="caromate-menu-custom-icon caromate-menu-svg" style="-webkit-mask-image:url(\'' . $escaped . '\');mask-image:url(\'' . $escaped . '\');" aria-hidden="true"></span>';
		}

		return '<img class="caromate-menu-custom-icon caromate-menu-img" src="' . esc_url( $safe_url ) . '" alt="" aria-hidden="true" />';
	}

	/**
	 * Erfasst alle registrierten Menüpunkte vor der Ausblendung in exakter Sidebar-Reihenfolge
	 */
	public static function capture_admin_menus(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		global $menu;

		if ( empty( $menu ) || ! is_array( $menu ) ) {
			return;
		}

		$sorted_menu = $menu;
		ksort( $sorted_menu );

		$items = array();

		foreach ( $sorted_menu as $entry ) {
			if ( empty( $entry[0] ) || empty( $entry[2] ) ) {
				continue;
			}

			$slug  = (string) $entry[2];
			$title = (string) $entry[0];
			$cap   = (string) ( $entry[1] ?? 'read' );
			$class = (string) ( $entry[4] ?? '' );
			$icon  = isset( $entry[6] ) && is_string( $entry[6] ) ? $entry[6] : '';

			// Trennlinien überspringen.
			if ( false !== strpos( $class, 'wp-menu-separator' ) || str_starts_with( $slug, 'separator' ) ) {
				continue;
			}

			// Berechtigungsprüfung.
			if ( ! current_user_can( $cap ) ) {
				continue;
			}

			// Eigene Einstellungsseite nicht zur Auswahl anbieten.
			if ( 'lean-security' === $slug ) {
				continue;
			}

			// Versteckte Menüs oder Onboarding-Assistenten überspringen.
			if ( false !== stripos( $class, 'hidden' ) || false !== stripos( $slug, 'onboarding' ) || false !== stripos( $slug, 'setup-wizard' ) ) {
				continue;
			}

			// Titel bereinigen (HTML-Tags und Badge-Zähler wie "Plugins 1" entfernen).
			$stripped    = preg_replace( '/<span[^>]*>.*?<\/span>/s', '', $title );
			$clean_title = trim( wp_strip_all_tags( is_string( $stripped ) ? $stripped : $title ) );

			if ( empty( $clean_title ) || false !== stripos( $clean_title, 'onboarding' ) ) {
				continue;
			}

			$items[ $slug ] = array(
				'title' => $clean_title,
				'icon'  => $icon,
			);
		}

		if ( ! empty( $items ) ) {
			self::$captured_menus = $items;
			if ( get_option( 'caromate_lean_security_menu_list' ) !== $items ) {
				update_option( 'caromate_lean_security_menu_list', $items, false );
			}
		}
	}

	/**
	 * Gibt alle verfügbaren Admin-Menüs zurück
	 */
	public static function get_admin_menus(): array {
		if ( ! empty( self::$captured_menus ) ) {
			return self::$captured_menus;
		}

		self::capture_admin_menus();

		if ( ! empty( self::$captured_menus ) ) {
			return self::$captured_menus;
		}

		$cached = get_option( 'caromate_lean_security_menu_list' );
		if ( ! empty( $cached ) && is_array( $cached ) ) {
			return $cached;
		}

		return array();
	}
}
