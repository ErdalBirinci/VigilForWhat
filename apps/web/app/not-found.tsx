import Link from 'next/link';
import { ArrowRightIcon, SearchIcon } from '../components/Icons';
import { eyebrowClass, linkClass, primaryButton } from '../lib/styles';

export default function NotFound() {
  return (
    <div className="mx-auto max-w-2xl">
      <div className="glass-card px-6 py-12 text-center sm:px-12 sm:py-16">
        <div className="relative mx-auto flex h-28 w-28 items-center justify-center">
          <span className="absolute inset-0 rounded-[2rem] bg-gradient-to-br from-teal-100 via-sky-100 to-indigo-100 shadow-[0_26px_40px_-22px_rgba(15,58,110,0.45)] ring-1 ring-white" />
          <span className="relative text-teal-700">
            <SearchIcon className="h-11 w-11" />
          </span>
        </div>
        <p className={`${eyebrowClass} mt-7`}>Error 404</p>
        <h1 className="mt-4 text-3xl font-extrabold tracking-tight text-slate-900 sm:text-4xl">Page not found</h1>
        <p className="mx-auto mt-3 max-w-md text-slate-600">
          The page you asked for does not exist or has moved. Start from the home page or verify an existing report.
        </p>
        <div className="mt-7 flex flex-wrap justify-center gap-3">
          <Link href="/" className={primaryButton}>
            Back to the home page
            <ArrowRightIcon className="h-4 w-4" />
          </Link>
          <Link href="/verify" className={linkClass}>
            Verify a report
          </Link>
        </div>
      </div>
    </div>
  );
}
