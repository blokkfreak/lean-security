<?php
/**
 * Mediathek-Sichtbarkeit und Zugriffsschutz für Nicht-Administratoren.
 *
 * @package CaroMate\LeanSecurity
 */

namespace CaroMate\LeanSecurity;

use WP_Error;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Beschränkt Medienabfragen, Einzelabrufe und Bearbeitung auf eigene Uploads.
 */
class Media {

	/**
	 * Registriert die Filter für Liste, Modal, REST-API und Capabilities.
	 */
	public static function init(): void {
		add_action( 'pre_get_posts', array( __CLASS__, 'filter_media_list_view' ) );
		add_filter( 'ajax_query_attachments_args', array( __CLASS__, 'filter_media_grid_view' ) );
		add_filter( 'rest_attachment_query', array( __CLASS__, 'filter_rest_media_query' ), 10, 1 );
		add_filter( 'rest_request_before_callbacks', array( __CLASS__, 'restrict_single_rest_media' ), 10, 3 );
		add_filter( 'map_meta_cap', array( __CLASS__, 'restrict_attachment_caps' ), 10, 4 );
	}

	/**
	 * Filtert die Listenansicht der Mediathek.
	 *
	 * @param \WP_Query $query Abfrageobjekt.
	 */
	public static function filter_media_list_view( $query ): void {
		if ( ! is_admin() || ! $query->is_main_query() ) {
			return;
		}

		$pagenow   = isset( $GLOBALS['pagenow'] ) ? (string) $GLOBALS['pagenow'] : '';
		$post_type = $query->get( 'post_type' );
		$is_media  = ( 'upload.php' === $pagenow ) || ( 'attachment' === $post_type ) || ( is_array( $post_type ) && in_array( 'attachment', $post_type, true ) );

		if ( ! $is_media ) {
			return;
		}

		if ( ! current_user_can( 'manage_options' ) ) {
			$query->set( 'author', get_current_user_id() );
		}
	}

	/**
	 * Filtert die Grid-/Modal-Ansicht (AJAX) der Mediathek.
	 *
	 * @param array<string, mixed> $query Abfrageargumente.
	 * @return array<string, mixed>
	 */
	public static function filter_media_grid_view( array $query ): array {
		if ( ! current_user_can( 'manage_options' ) ) {
			$query['author'] = get_current_user_id();
		}
		return $query;
	}

	/**
	 * Filtert Listenabfragen für Medien über die REST-API.
	 *
	 * @param array<string, mixed> $args Abfrageargumente.
	 * @return array<string, mixed>
	 */
	public static function filter_rest_media_query( array $args ): array {
		if ( ! current_user_can( 'manage_options' ) ) {
			$args['author'] = get_current_user_id();
		}
		return $args;
	}

	/**
	 * Blockiert REST-Einzelabrufe (/wp/v2/media/{id}) fremder Dateien für angemeldete Nicht-Admins.
	 *
	 * @param mixed            $response Bisherige Antwort.
	 * @param array            $handler  Route-Handler.
	 * @param \WP_REST_Request $request  REST-Anfrage.
	 * @return mixed
	 */
	public static function restrict_single_rest_media( $response, array $handler, $request ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundBeforeLastUsed -- WordPress Filter-Signatur.
		if ( ! is_user_logged_in() || current_user_can( 'manage_options' ) ) {
			return $response;
		}

		if ( ! is_object( $request ) || ! method_exists( $request, 'get_route' ) ) {
			return $response;
		}

		if ( ! preg_match( '#^/wp/v2/media/(\d+)$#', (string) $request->get_route(), $matches ) ) {
			return $response;
		}

		$post = get_post( (int) $matches[1] );
		if ( $post && 'attachment' === $post->post_type && get_current_user_id() !== (int) $post->post_author ) {
			return new WP_Error(
				'lean_security_media_forbidden',
				__( 'Zugriff auf fremde Mediendateien ist nicht erlaubt.', 'lean-security' ),
				array( 'status' => 403 )
			);
		}

		return $response;
	}

	/**
	 * Sperrt Bearbeitung und Löschung fremder Medien (z. B. über post.php?post=ID&action=edit).
	 *
	 * @param string[] $caps    Erforderliche Primitive Capabilities.
	 * @param string   $cap     Geprüfte Meta-Capability.
	 * @param int      $user_id Benutzer-ID.
	 * @param array    $args    Zusätzliche Argumente (z. B. Post-ID).
	 * @return string[]
	 */
	public static function restrict_attachment_caps( array $caps, string $cap, int $user_id, array $args ): array {
		if ( ! in_array( $cap, array( 'edit_post', 'delete_post' ), true ) || empty( $args[0] ) ) {
			return $caps;
		}

		$post = get_post( (int) $args[0] );
		if ( ! $post || 'attachment' !== $post->post_type ) {
			return $caps;
		}

		if ( $user_id > 0 && (int) $post->post_author !== $user_id && ! user_can( $user_id, 'manage_options' ) ) {
			return array( 'do_not_allow' );
		}

		return $caps;
	}
}
