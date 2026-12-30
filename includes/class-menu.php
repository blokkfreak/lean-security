<?php
/**
 * Menüanpassung für das WordPress-Backend.
 *
 * @package CaroMate\LeanSecurity
 */

namespace CaroMate\LeanSecurity;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Menüanpassung für das WordPress-Backend
 */
class Menu {

	/**
	 * Entfernt die ausgewählten Menüeinträge aus der WordPress-Admin-Seitenleiste
	 *
	 * @param array $hidden_menus Array von Menü-Slugs (z. B. 'edit.php', 'upload.php').
	 */
	public static function init( array $hidden_menus ): void {
		if ( empty( $hidden_menus ) ) {
			return;
		}

		add_action(
			'admin_menu',
			function () use ( $hidden_menus ) {
				foreach ( $hidden_menus as $slug ) {
					// Schutz vor versehentlichem Aussperren aus den Einstellungen.
					if ( 'lean-security' === $slug ) {
						continue;
					}

					remove_menu_page( $slug );
				}
			},
			9999
		);
	}
}
