<?php
declare(strict_types=1);

namespace CakeDC\OAuth\Server\Test\Support;

use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamInterface;
use Psr\Http\Message\UriInterface;

/**
 * A request with one header exactly as it arrived, line breaks included. Nyholm refuses such a value; other
 * PSR-7 implementations may hand it over.
 */
final class RawHeaderRequest implements ServerRequestInterface
{
    public function __construct(
        private readonly ServerRequestInterface $request,
        private readonly string $header,
        private readonly string $value,
    ) {
    }

    private function with(ServerRequestInterface $request): self
    {
        return new self($request, $this->header, $this->value);
    }

    private function isRaw(string $name): bool
    {
        return strcasecmp($name, $this->header) === 0;
    }

    public function getHeaders(): array
    {
        return [$this->header => [$this->value]] + $this->request->getHeaders();
    }

    public function hasHeader(string $name): bool
    {
        return $this->isRaw($name) || $this->request->hasHeader($name);
    }

    public function getHeader(string $name): array
    {
        return $this->isRaw($name) ? [$this->value] : $this->request->getHeader($name);
    }

    public function getHeaderLine(string $name): string
    {
        return $this->isRaw($name) ? $this->value : $this->request->getHeaderLine($name);
    }

    public function withHeader(string $name, mixed $value): ServerRequestInterface
    {
        return $this->isRaw($name)
            ? $this->request->withHeader($name, $value)
            : $this->with($this->request->withHeader($name, $value));
    }

    public function withAddedHeader(string $name, mixed $value): ServerRequestInterface
    {
        return $this->with($this->request->withAddedHeader($name, $value));
    }

    public function withoutHeader(string $name): ServerRequestInterface
    {
        return $this->isRaw($name) ? $this->request : $this->with($this->request->withoutHeader($name));
    }

    public function getProtocolVersion(): string
    {
        return $this->request->getProtocolVersion();
    }

    public function withProtocolVersion(string $version): ServerRequestInterface
    {
        return $this->with($this->request->withProtocolVersion($version));
    }

    public function getBody(): StreamInterface
    {
        return $this->request->getBody();
    }

    public function withBody(StreamInterface $body): ServerRequestInterface
    {
        return $this->with($this->request->withBody($body));
    }

    public function getRequestTarget(): string
    {
        return $this->request->getRequestTarget();
    }

    public function withRequestTarget(string $requestTarget): ServerRequestInterface
    {
        return $this->with($this->request->withRequestTarget($requestTarget));
    }

    public function getMethod(): string
    {
        return $this->request->getMethod();
    }

    public function withMethod(string $method): ServerRequestInterface
    {
        return $this->with($this->request->withMethod($method));
    }

    public function getUri(): UriInterface
    {
        return $this->request->getUri();
    }

    public function withUri(UriInterface $uri, bool $preserveHost = false): ServerRequestInterface
    {
        return $this->with($this->request->withUri($uri, $preserveHost));
    }

    public function getServerParams(): array
    {
        return $this->request->getServerParams();
    }

    public function getCookieParams(): array
    {
        return $this->request->getCookieParams();
    }

    public function withCookieParams(array $cookies): ServerRequestInterface
    {
        return $this->with($this->request->withCookieParams($cookies));
    }

    public function getQueryParams(): array
    {
        return $this->request->getQueryParams();
    }

    public function withQueryParams(array $query): ServerRequestInterface
    {
        return $this->with($this->request->withQueryParams($query));
    }

    public function getUploadedFiles(): array
    {
        return $this->request->getUploadedFiles();
    }

    public function withUploadedFiles(array $uploadedFiles): ServerRequestInterface
    {
        return $this->with($this->request->withUploadedFiles($uploadedFiles));
    }

    public function getParsedBody(): mixed
    {
        return $this->request->getParsedBody();
    }

    public function withParsedBody(mixed $data): ServerRequestInterface
    {
        return $this->with($this->request->withParsedBody($data));
    }

    public function getAttributes(): array
    {
        return $this->request->getAttributes();
    }

    public function getAttribute(string $name, mixed $default = null): mixed
    {
        return $this->request->getAttribute($name, $default);
    }

    public function withAttribute(string $name, mixed $value): ServerRequestInterface
    {
        return $this->with($this->request->withAttribute($name, $value));
    }

    public function withoutAttribute(string $name): ServerRequestInterface
    {
        return $this->with($this->request->withoutAttribute($name));
    }
}
