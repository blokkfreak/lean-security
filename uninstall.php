<?php
/**
 * Deinstallationsroutine für Lean Security.
 * Entfernt Plugin-Optionen und angelegte Transients.
 *
 * @package CaroMate\LeanSecurity
 */

declare(strict_types=1);

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

/**
 * Bereinigt alle Lean-Security-Daten für die aktuelle Website.
 */
$lean_security_cleanup_site = static function (): void {
	delete_option( 'caromate_lean_security_options' );
	delete_option( 'caromate_lean_security_menu_list' );
	delete_transient( 'lean_security_update_info' );
	delete_transient( 'lean_sec_login_tracker' );

	global $wpdb;
	if ( isset( $wpdb ) && $wpdb instanceof \wpdb ) {
		$patterns = array(
			$wpdb->esc_like( '_transient_lean_sec_lock_' ) . '%',
			$wpdb->esc_like( '_transient_timeout_lean_sec_lock_' ) . '%',
			$wpdb->esc_like( '_transient_lean_sec_fails_' ) . '%',
			$wpdb->esc_like( '_transient_timeout_lean_sec_fails_' ) . '%',
		);

		$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Bereinigung dynamischer Login-Limit-Transients bei Deinstallation.
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s",
				$patterns[0],
				$patterns[1],
				$patterns[2],
				$patterns[3]
			)
		);
	}
};

if ( is_multisite() ) {
	$lean_security_site_ids = get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	);
	foreach ( $lean_security_site_ids as $lean_security_site_id ) {
		switch_to_blog( (int) $lean_security_site_id );
		$lean_security_cleanup_site();
		restore_current_blog();
	}
} else {
	$lean_security_cleanup_site();
}
