import React from 'react';

interface Props {
  size?: number;
}

export const BrandIcon: React.FC<Props> = ({ size = 34 }) => (
  <svg
    xmlns="http://www.w3.org/2000/svg"
    viewBox="0 0 64 64"
    width={size}
    height={size}
    role="img"
    aria-label="OpenDNS"
    style={{ display: 'block', flexShrink: 0 }}
  >
    <rect x="2" y="2" width="60" height="60" rx="14" fill="#2563EB" />
    <path
      d="M 49.5 28.0 A 18 18 0 1 1 36.0 14.5"
      fill="none"
      stroke="#FFFFFF"
      strokeWidth="5.5"
      strokeLinecap="round"
    />
    <circle cx="44.7" cy="19.3" r="4.5" fill="#34D399" />
    <path
      d="M 33.8 21.5 L 25.2 33.2 L 31.3 33.2 L 29.6 42.5 L 38.8 30.8 L 32.7 30.8 Z"
      fill="#FFFFFF"
    />
  </svg>
);
