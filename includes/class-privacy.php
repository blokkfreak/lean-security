<?php
/**
 * Datenschutz (Gravatar-Block) und HTML-sichere E-Mail-Verschleierung.
 *
 * @package CaroMate\LeanSecurity
 */

namespace CaroMate\LeanSecurity;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Unterbindet Gravatar-Verbindungen und verschleiert E-Mails nur in Textknoten und mailto-Links.
 */
class Privacy {

	/**
	 * Initialisiert Datenschutz-Filter.
	 *
	 * @param bool $disable_gravatar Gravatar vollständig blockieren.
	 * @param bool $email_obfuscator E-Mail-Adressen verschleiern.
	 */
	public static function init( bool $disable_gravatar, bool $email_obfuscator ): void {
		if ( $disable_gravatar ) {
			add_filter( 'option_show_avatars', '__return_zero' );
			add_filter( 'pre_get_avatar', '__return_empty_string' );
			add_filter( 'pre_get_avatar_data', array( __CLASS__, 'blank_avatar_data' ) );
			add_filter( 'get_avatar', '__return_empty_string' );
			add_filter( 'get_avatar_url', '__return_empty_string' );
		}

		if ( $email_obfuscator ) {
			add_filter( 'the_content', array( __CLASS__, 'obfuscate_emails' ), 20 );
			add_filter( 'widget_text_content', array( __CLASS__, 'obfuscate_emails' ), 20 );
		}
	}

	/**
	 * Verhindert den Aufbau externer Gravatar-URLs in Avatar-Daten.
	 *
	 * @param array<string, mixed> $args Avatar-Argumente.
	 * @return array<string, mixed>
	 */
	public static function blank_avatar_data( array $args ): array {
		$args['url']          = '';
		$args['found_avatar'] = false;
		return $args;
	}

	/**
	 * Verschleiert E-Mail-Adressen in Textknoten und mailto:-Attributen, ohne HTML-Attribute,
	 * Dateinamen (z. B. hero@2x.jpg), Script-, Style- oder Code-Blöcke zu beschädigen.
	 *
	 * @param mixed $content Auszugebender Inhalt.
	 * @return mixed
	 */
	public static function obfuscate_emails( $content ) {
		if ( ! is_string( $content ) || '' === $content || false === strpos( $content, '@' ) ) {
			return $content;
		}

		$pattern = '/(<!--.*?-->|<(script|style|textarea|code|pre)\b[^>]*>.*?<\/\2>|<[^>]+>)|([^<]+)/is';
		$result  = preg_replace_callback(
			$pattern,
			static function ( array $matches ): string {
				if ( isset( $matches[3] ) && '' !== $matches[3] ) {
					$updated = preg_replace_callback(
						'/\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b/',
						static function ( array $email_match ): string {
							if ( preg_match( '/@\d+x\.(?:jpe?g|png|gif|webp|avif|svg)$/i', $email_match[1] ) ) {
								return $email_match[1];
							}
							return antispambot( $email_match[1] );
						},
						$matches[3]
					);
					return is_string( $updated ) ? $updated : $matches[3];
				}

				$token = $matches[1];
				if ( preg_match( '/^<a\b/i', $token ) && false !== stripos( $token, 'mailto:' ) ) {
					$updated = preg_replace_callback(
						'/(\bhref\s*=\s*[\'"]mailto:)([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})([^\'"]*[\'"])/i',
						static function ( array $href_match ): string {
							return $href_match[1] . antispambot( $href_match[2] ) . $href_match[3];
						},
						$token
					);
					return is_string( $updated ) ? $updated : $token;
				}

				return $token;
			},
			$content
		);

		return is_string( $result ) ? $result : $content;
	}
}
