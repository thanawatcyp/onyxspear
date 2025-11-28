'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { Shield, Home, ListTodo, PlusCircle } from 'lucide-react';

export default function Navbar() {
  const pathname = usePathname();

  const isActive = (path) => pathname === path;

  return (
    <nav className="bg-gray-900 border-b border-gray-800">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="flex items-center justify-between h-16">
          {/* Logo */}
          <Link href="/" className="flex items-center space-x-3">
            <Shield className="h-8 w-8 text-red-500" />
            <span className="text-white text-xl font-bold">OnyxSpear</span>
            <span className="text-gray-400 text-sm">Red-Team Agent</span>
          </Link>

          {/* Navigation Links */}
          <div className="flex space-x-4">
            <Link
              href="/"
              className={`flex items-center space-x-2 px-3 py-2 rounded-md text-sm font-medium transition-colors ${
                isActive('/')
                  ? 'bg-gray-800 text-white'
                  : 'text-gray-300 hover:bg-gray-700 hover:text-white'
              }`}
            >
              <Home className="h-4 w-4" />
              <span>Dashboard</span>
            </Link>

            <Link
              href="/tasks"
              className={`flex items-center space-x-2 px-3 py-2 rounded-md text-sm font-medium transition-colors ${
                isActive('/tasks')
                  ? 'bg-gray-800 text-white'
                  : 'text-gray-300 hover:bg-gray-700 hover:text-white'
              }`}
            >
              <ListTodo className="h-4 w-4" />
              <span>Tasks</span>
            </Link>

            <Link
              href="/tasks/new"
              className="flex items-center space-x-2 px-3 py-2 rounded-md text-sm font-medium bg-red-600 text-white hover:bg-red-700 transition-colors"
            >
              <PlusCircle className="h-4 w-4" />
              <span>New Scan</span>
            </Link>
          </div>
        </div>
      </div>
    </nav>
  );
}
