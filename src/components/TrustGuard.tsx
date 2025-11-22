import { motion } from "framer-motion";
import { Shield, Settings, CheckCircle2, Lock, Database } from "lucide-react";

const TrustGuard = () => {
  const trustScore = 95;
  const trustStatus = "safe"; // safe, warning, danger

  const diagnosticCards = [
    {
      icon: <span className="text-2xl">G</span>,
      title: "Phishing Database",
      status: "Clean",
      isSecure: true,
    },
    {
      icon: <Lock className="w-6 h-6" />,
      title: "SSL/Encryption",
      status: "Secure",
      isSecure: true,
    },
    {
      icon: <Database className="w-6 h-6" />,
      title: "Breach History",
      status: "No Leaks",
      isSecure: true,
    },
  ];

  return (
    <div className="relative w-[400px] h-[600px] bg-background overflow-hidden">
      {/* Animated Gradient Mesh Background */}
      <div className="absolute inset-0 gradient-mesh opacity-50" />
      
      {/* Scan Line Effect */}
      <div className="absolute inset-x-0 h-[2px] bg-gradient-to-r from-transparent via-primary to-transparent scan-line" 
           style={{ 
             filter: "blur(1px)",
             boxShadow: "0 0 10px hsl(var(--primary))"
           }} 
      />

      {/* Main Content Container */}
      <div className="relative z-10 flex flex-col h-full p-6 gap-6">
        {/* Header - Floating Glass Navbar */}
        <motion.header 
          className="glass-elevated flex items-center justify-between p-4"
          initial={{ y: -20, opacity: 0 }}
          animate={{ y: 0, opacity: 1 }}
          transition={{ duration: 0.6, ease: "easeOut" }}
        >
          <div className="flex items-center gap-2">
            <Shield className="w-6 h-6 text-primary" />
            <h1 className="text-xl font-bold tracking-tight">TrustGuard</h1>
          </div>
          <motion.button
            className="p-2 rounded-lg glass-card hover:bg-glass-bg/40 transition-colors"
            whileHover={{ rotate: 90 }}
            transition={{ duration: 0.3 }}
          >
            <Settings className="w-5 h-5 text-muted-foreground" />
          </motion.button>
        </motion.header>

        {/* Hero Section - 3D Breathing Shield */}
        <motion.div 
          className="flex-1 flex items-center justify-center"
          initial={{ scale: 0.8, opacity: 0 }}
          animate={{ scale: 1, opacity: 1 }}
          transition={{ duration: 0.8, ease: "easeOut", delay: 0.2 }}
        >
          <div className="relative w-56 h-56">
            {/* Rotating Glow Ring */}
            <div className="absolute inset-0 rotate-glow">
              <div 
                className="w-full h-full rounded-full"
                style={{
                  background: `conic-gradient(
                    from 0deg,
                    transparent 0deg,
                    hsl(var(--trust-safe)) 90deg,
                    transparent 180deg
                  )`,
                  filter: "blur(20px)",
                  opacity: 0.6,
                }}
              />
            </div>

            {/* 3D Orb/Shield Container */}
            <motion.div 
              className="absolute inset-4 glass-elevated flex flex-col items-center justify-center rounded-full breathe-safe"
              style={{
                transformStyle: "preserve-3d",
              }}
            >
              {/* Inner Shield Icon */}
              <Shield className="w-12 h-12 text-trust-safe mb-2" strokeWidth={2.5} />
              
              {/* Trust Score */}
              <div className="text-6xl font-bold text-foreground tracking-tighter">
                {trustScore}
              </div>
              
              {/* Status Label */}
              <div className="text-sm font-medium text-trust-safe uppercase tracking-wider mt-1">
                Secure
              </div>
            </motion.div>
          </div>
        </motion.div>

        {/* Diagnostic Layer - 3D Cards */}
        <div className="space-y-3">
          {diagnosticCards.map((card, index) => (
            <motion.div
              key={index}
              className="card-3d"
              initial={{ y: 20, opacity: 0 }}
              animate={{ y: 0, opacity: 1 }}
              transition={{ 
                duration: 0.5, 
                ease: "easeOut", 
                delay: 0.4 + index * 0.1 
              }}
            >
              <div className="card-3d-content glass-card p-4">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <div className="flex items-center justify-center w-10 h-10 glass-elevated rounded-lg text-foreground">
                      {card.icon}
                    </div>
                    <div>
                      <div className="text-sm font-semibold text-foreground">
                        {card.title}
                      </div>
                      <div className="text-xs text-muted-foreground">
                        {card.status}
                      </div>
                    </div>
                  </div>
                  <CheckCircle2 className="w-5 h-5 text-trust-safe" />
                </div>
              </div>
            </motion.div>
          ))}
        </div>

        {/* Action Zone - Neumorphic Button */}
        <motion.button
          className="neuro-button w-full py-4 text-primary-foreground text-base uppercase tracking-wide"
          initial={{ y: 20, opacity: 0 }}
          animate={{ y: 0, opacity: 1 }}
          transition={{ duration: 0.6, ease: "easeOut", delay: 0.7 }}
          whileHover={{ scale: 1.02 }}
          whileTap={{ scale: 0.98 }}
        >
          Report Phishing
        </motion.button>
      </div>
    </div>
  );
};

export default TrustGuard;
