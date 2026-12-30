<?php
/**
 * Plugin Name:       Lean Security
 * Plugin URI:        https://github.com/blokkfreak/lean-security
 * Description:       Minimalistische, ressourcenschonende WordPress-Sicherheits- und Härtungsfunktionen ohne Ballast.
 * Version:           1.4.0
 * Requires at least: 6.0
 * Requires PHP:      8.0
 * Author:            CaroMate.
 * Author URI:        https://caromate.de/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Update URI:        https://github.com/blokkfreak/lean-security
 * Text Domain:       lean-security
 * Domain Path:       /languages
 *
 * @package CaroMate\LeanSecurity
 */

namespace CaroMate\LeanSecurity;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'LEAN_SECURITY_VERSION', '1.4.0' );
define( 'LEAN_SECURITY_FILE', __FILE__ );
define( 'LEAN_SECURITY_DIR', plugin_dir_path( __FILE__ ) );
define( 'LEAN_SECURITY_URL', plugin_dir_url( __FILE__ ) );
define( 'LEAN_SECURITY_OPTION_KEY', 'caromate_lean_security_options' );
define( 'LEAN_SECURITY_UPDATE_URL', 'https://github.com/blokkfreak/lean-security/releases/latest/download/update.json' );

require_once LEAN_SECURITY_DIR . 'includes/class-updater.php';
require_once LEAN_SECURITY_DIR . 'includes/class-admin.php';
require_once LEAN_SECURITY_DIR . 'includes/class-limit-login.php';
require_once LEAN_SECURITY_DIR . 'includes/class-hardening.php';
require_once LEAN_SECURITY_DIR . 'includes/class-comments.php';
require_once LEAN_SECURITY_DIR . 'includes/class-media.php';
require_once LEAN_SECURITY_DIR . 'includes/class-privacy.php';
require_once LEAN_SECURITY_DIR . 'includes/class-menu.php';
require_once LEAN_SECURITY_DIR . 'includes/class-plugin.php';

add_action( 'plugins_loaded', array( __NAMESPACE__ . '\\Plugin', 'get_instance' ) );
