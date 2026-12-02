import React from 'react';
import { Outlet } from 'react-router-dom';
import { Sidebar } from './Sidebar';
import { AIAssistantDrawer } from '../common/AIAssistantDrawer';

export const AppLayout: React.FC = () => {
  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[#070a12] text-slate-100 font-sans antialiased">
      <Sidebar />
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden relative">
        <main className="flex-1 overflow-y-auto p-6 bg-[#070a12]">
          <Outlet />
        </main>
        <AIAssistantDrawer />
      </div>
    </div>
  );
};
