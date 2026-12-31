<?php
declare(strict_types = 1);

namespace Spaze\SecurityTxt\Fetcher;

use JsonSerializable;
use Override;
use Spaze\SecurityTxt\Json\SecurityTxtJson;
use Spaze\SecurityTxt\Json\SecurityTxtJsonValueFactory;
use Spaze\SecurityTxt\SecurityTxtPrintableValue;
use Spaze\SecurityTxt\Violations\SecurityTxtSpecViolation;
use Spaze\SecurityTxt\Violations\SecurityTxtWellKnownPathOnly;
use Uri\WhatWg\Url;

final readonly class SecurityTxtFetchResult implements JsonSerializable
{

	/**
	 * @param array<string, SecurityTxtRedirects> $redirects
	 * @param array<int, string> $lines
	 * @param list<SecurityTxtSpecViolation> $errors
	 * @param list<SecurityTxtSpecViolation> $warnings
	 */
	public function __construct(
		private Url $constructedUrl,
		private Url $finalUrl,
		private array $redirects,
		private string $contents,
		private array $lines,
		private array $errors,
		private array $warnings,
		private ?SecurityTxtWellKnownPathOnly $wellKnownPathOnly = null,
	) {
	}


	/**
	 * The file contents fetched from the host, do not render as HTML or feed it to a Markdown parser, could be malicious.
	 */
	public function getContents(): string
	{
		return $this->contents;
	}


	/**
	 * @param int<1, max> $line
	 * @return string|null
	 */
	public function getLine(int $line): ?string
	{
		return $this->lines[$line - 1] ?? null;
	}


	public function getFinalUrl(): Url
	{
		return $this->finalUrl;
	}


	public function getConstructedUrl(): Url
	{
		return $this->constructedUrl;
	}


	/**
	 * The redirect URLs, do not render as HTML or Markdown, could be malicious.
	 *
	 * @return array<string, SecurityTxtRedirects>
	 */
	public function getRedirects(): array
	{
		return $this->redirects;
	}


	/**
	 * @return list<SecurityTxtSpecViolation>
	 */
	public function getErrors(): array
	{
		return $this->errors;
	}


	/**
	 * @return list<SecurityTxtSpecViolation>
	 */
	public function getWarnings(): array
	{
		return $this->warnings;
	}


	/**
	 * Set when there is no usable file at the top-level location, and says why. Requiring that location only decides whether this is among the warnings too. A stored result
	 * may come from a version that didn't keep this, so null on one doesn't say that there is a file.
	 */
	public function getWellKnownPathOnly(): ?SecurityTxtWellKnownPathOnly
	{
		return $this->wellKnownPathOnly;
	}


	/**
	 * @return array<string, mixed>
	 */
	#[Override]
	public function jsonSerialize(): array
	{
		$contents = new SecurityTxtJsonValueFactory()->create('contents', $this->getContents());
		return [
			'class' => $this::class,
			'formatVersion' => SecurityTxtJson::FORMAT_VERSION,
			// Spelled the way this library spells one, not decoded: `toUnicodeString()` on a host whose punycode does not survive decoding writes a URL naming another host,
			// which `SecurityTxtJson` then refuses as not a URL this library writes, taking a whole stored result down over a URL nobody stored
			'constructedUrl' => new SecurityTxtPrintableValue($this->getConstructedUrl())->render(),
			'finalUrl' => new SecurityTxtPrintableValue($this->getFinalUrl())->render(),
			'redirects' => array_map(fn(SecurityTxtRedirects $redirects): array => $redirects->toStrings(), $this->getRedirects()),
			$contents->getKey() => $contents->getValue(),
			'errors' => $this->getErrors(),
			'warnings' => $this->getWarnings(),
			'wellKnownPathOnly' => $this->getWellKnownPathOnly(),
		];
	}

}
