<?php
/**
 * Kommentare global und REST-/XML-RPC-seitig abschalten.
 *
 * @package CaroMate\LeanSecurity
 */

namespace CaroMate\LeanSecurity;

use WP_Error;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Deaktiviert Kommentare im Frontend, Backend, REST-API und XML-RPC.
 */
class Comments {

	/**
	 * Registriert alle Kommentar-Sperren.
	 */
	public static function init(): void {
		add_action( 'admin_init', array( __CLASS__, 'remove_comment_support' ) );
		add_filter( 'comments_open', '__return_false', 20 );
		add_filter( 'pings_open', '__return_false', 20 );
		add_filter( 'comments_array', '__return_empty_array', 10 );
		add_action( 'admin_menu', array( __CLASS__, 'remove_admin_menu' ) );
		add_action( 'wp_before_admin_bar_render', array( __CLASS__, 'remove_admin_bar_comments' ) );
		add_action( 'init', array( __CLASS__, 'block_comments_post_request' ) );

		// REST-API und XML-RPC absichern.
		add_filter( 'rest_allow_anonymous_comments', '__return_false' );
		add_filter( 'rest_endpoints', array( __CLASS__, 'remove_rest_comment_endpoints' ) );
		add_filter( 'rest_pre_insert_comment', array( __CLASS__, 'block_rest_comment_insert' ) );
		add_filter( 'xmlrpc_methods', array( __CLASS__, 'remove_xmlrpc_comment_methods' ) );
	}

	/**
	 * Entfernt Kommentar- und Trackback-Support von allen Beitragstypen.
	 */
	public static function remove_comment_support(): void {
		$post_types = get_post_types();
		foreach ( $post_types as $post_type ) {
			if ( post_type_supports( $post_type, 'comments' ) ) {
				remove_post_type_support( $post_type, 'comments' );
				remove_post_type_support( $post_type, 'trackbacks' );
			}
		}
	}

	/**
	 * Entfernt den Menüpunkt „Kommentare“.
	 */
	public static function remove_admin_menu(): void {
		remove_menu_page( 'edit-comments.php' );
	}

	/**
	 * Entfernt das Kommentar-Symbol aus der Admin-Bar.
	 */
	public static function remove_admin_bar_comments(): void {
		global $wp_admin_bar;
		if ( is_object( $wp_admin_bar ) ) {
			$wp_admin_bar->remove_node( 'comments' );
		}
	}

	/**
	 * Blockiert direkte POST-/GET-Zugriffe auf wp-comments-post.php.
	 */
	public static function block_comments_post_request(): void {
		global $pagenow;
		if ( 'wp-comments-post.php' === $pagenow ) {
			wp_die(
				esc_html__( 'Kommentare sind auf dieser Website deaktiviert.', 'lean-security' ),
				esc_html__( 'Kommentarfunktion gesperrt', 'lean-security' ),
				array( 'response' => 403 )
			);
		}
	}

	/**
	 * Entfernt REST-Endpunkte für Kommentare.
	 *
	 * @param array<string, mixed> $endpoints Registrierte REST-Endpunkte.
	 * @return array<string, mixed>
	 */
	public static function remove_rest_comment_endpoints( array $endpoints ): array {
		unset( $endpoints['/wp/v2/comments'] );
		unset( $endpoints['/wp/v2/comments/(?P<id>[\d]+)'] );
		return $endpoints;
	}

	/**
	 * Blockiert das Einfügen von Kommentaren über die REST-API als zusätzliche Absicherung.
	 *
	 * @return WP_Error
	 */
	public static function block_rest_comment_insert(): WP_Error {
		return new WP_Error(
			'lean_security_comments_disabled',
			__( 'Kommentare sind auf dieser Website deaktiviert.', 'lean-security' ),
			array( 'status' => 403 )
		);
	}

	/**
	 * Entfernt XML-RPC-Methoden für Kommentare.
	 *
	 * @param array<string, mixed> $methods Registrierte XML-RPC-Methoden.
	 * @return array<string, mixed>
	 */
	public static function remove_xmlrpc_comment_methods( array $methods ): array {
		$blocked = array(
			'wp.newComment',
			'wp.editComment',
			'wp.deleteComment',
			'wp.getComments',
			'wp.getComment',
			'wp.getCommentCount',
		);

		foreach ( $blocked as $method ) {
			unset( $methods[ $method ] );
		}

		return $methods;
	}
}
