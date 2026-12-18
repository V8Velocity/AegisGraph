"use client";

import React from "react";
import { AnimatePresence, motion } from "framer-motion";
import { useAegis } from "@/context/AegisContext";

export function ToastBanner() {
  const { toast } = useAegis();
  return (
    <AnimatePresence>
      {toast && (
        <motion.div
          role="status"
          aria-live="polite"
          initial={{ opacity: 0, y: 18 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: 18 }}
          className={`fixed bottom-4 left-4 right-4 z-[60] max-w-md rounded-2xl border px-4 py-3 font-mono text-xs font-medium text-white shadow-lg sm:bottom-6 sm:left-auto sm:right-6 sm:rounded-full sm:px-5 ${
            toast.tone === "coral"
              ? "border-[#FF4D2E] bg-[#FF4D2E]"
              : "border-[#002270] bg-[#0038A8]"
          }`}
        >
          {toast.text}
        </motion.div>
      )}
    </AnimatePresence>
  );
}
