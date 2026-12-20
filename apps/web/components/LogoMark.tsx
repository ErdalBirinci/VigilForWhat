export default function LogoMark({ className = '' }: { className?: string }) {
  return (
    <span className={`logo-mark ${className}`} aria-hidden="true">
      <span className="logo-mark-inner">V</span>
    </span>
  );
}
