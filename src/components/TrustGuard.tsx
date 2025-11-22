import { motion, AnimatePresence } from "framer-motion";
import { Shield, Settings, CheckCircle2, Lock, Database, AlertTriangle, X, Loader2 } from "lucide-react";

interface TrustGuardProps {
  status: 'scanning' | 'safe' | 'danger';
  url?: string;
}

const TrustGuard = ({ status, url = "https://www.google.com/search?q=google.com" }: TrustGuardProps) => {
  const trustScore = status === 'safe' ? 95 : status === 'danger' ? 25 : 0;

  const getDiagnosticCards = () => {
    if (status === 'danger') {
      return [
        {
          icon: <span className="text-2xl">G</span>,
          title: "Phishing Database",
          status: "THREAT FOUND",
          isSecure: false,
        },
        {
          icon: <Lock className="w-6 h-6" />,
          title: "SSL/Encryption",
          status: "Caution",
          isSecure: 'warning',
        },
        {
          icon: <Database className="w-6 h-6" />,
          title: "Breach History",
          status: "Clean",
          isSecure: true,
        },
      ];
    }
    return [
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
  };

  const diagnosticCards = getDiagnosticCards();

  return (
    <div className={`relative w-[400px] h-[600px] bg-background overflow-hidden transition-all duration-500 ${status === 'danger' ? 'danger-glow' : ''}`}>
      {/* Animated Gradient Mesh Background */}
      <div className={`absolute inset-0 gradient-mesh opacity-50 transition-opacity duration-500 ${status === 'danger' ? 'opacity-70' : ''}`} />
      
      {/* Scan Line Effect */}
      {status !== 'danger' && (
        <div className="absolute inset-x-0 h-[2px] bg-gradient-to-r from-transparent via-primary to-transparent scan-line" 
             style={{ 
               filter: "blur(1px)",
               boxShadow: "0 0 10px hsl(var(--primary))"
             }} 
        />
      )}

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
            <Shield className={`w-6 h-6 ${status === 'danger' ? 'text-trust-danger' : 'text-primary'}`} />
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

        {/* URL Display for Safe/Danger States */}
        {(status === 'safe' || status === 'danger') && (
          <motion.div
            className="glass-card p-3 overflow-hidden"
            initial={{ y: -10, opacity: 0 }}
            animate={{ y: 0, opacity: 1 }}
            transition={{ duration: 0.4, delay: 0.1 }}
          >
            <p className="text-xs text-muted-foreground mb-1">Scanning</p>
            <p className="text-sm font-mono text-foreground truncate">{url}</p>
          </motion.div>
        )}

        {/* Hero Section - Dynamic Content Based on Status */}
        <AnimatePresence mode="wait">
          {status === 'scanning' ? (
            <motion.div
              key="scanning"
              className="flex-1 flex flex-col items-center justify-center"
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.5 }}
            >
              {/* Pulsing Radar */}
              <div className="relative w-48 h-48 flex items-center justify-center">
                <motion.div
                  className="absolute inset-0 rounded-full border-2 border-primary"
                  animate={{
                    scale: [1, 1.5, 1],
                    opacity: [0.5, 0, 0.5],
                  }}
                  transition={{
                    duration: 2,
                    repeat: Infinity,
                    ease: "easeInOut"
                  }}
                />
                <motion.div
                  className="absolute inset-4 rounded-full border-2 border-primary"
                  animate={{
                    scale: [1, 1.3, 1],
                    opacity: [0.7, 0, 0.7],
                  }}
                  transition={{
                    duration: 2,
                    repeat: Infinity,
                    ease: "easeInOut",
                    delay: 0.5
                  }}
                />
                <Loader2 className="w-16 h-16 text-primary animate-spin" />
              </div>
              
              <motion.div
                className="mt-8 text-center"
                animate={{ opacity: [0.7, 1, 0.7] }}
                transition={{ duration: 1.5, repeat: Infinity }}
              >
                <h2 className="text-2xl font-bold text-foreground mb-2">Analyzing current domain...</h2>
                <p className="text-sm font-mono text-primary glitch-text">{url}</p>
              </motion.div>
            </motion.div>
          ) : (
            <motion.div
              key={status}
              className="flex-1 flex items-center justify-center"
              initial={{ scale: 0.8, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              exit={{ scale: 0.8, opacity: 0 }}
              transition={{ duration: 0.6, ease: "easeOut" }}
            >
              <div className="relative w-56 h-56">
                {/* Rotating Glow Ring */}
                <div className={`absolute inset-0 ${status === 'danger' ? '' : 'rotate-glow'}`}>
                  <div 
                    className="w-full h-full rounded-full"
                    style={{
                      background: status === 'danger' 
                        ? `conic-gradient(
                            from 0deg,
                            transparent 0deg,
                            hsl(var(--trust-danger)) 90deg,
                            transparent 180deg
                          )`
                        : `conic-gradient(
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
                  className={`absolute inset-4 glass-elevated flex flex-col items-center justify-center rounded-full ${
                    status === 'danger' ? 'breathe-danger' : 'breathe-safe'
                  }`}
                  style={{
                    transformStyle: "preserve-3d",
                  }}
                >
                  {/* Inner Shield Icon */}
                  {status === 'danger' ? (
                    <AlertTriangle className="w-12 h-12 text-trust-danger mb-2" strokeWidth={2.5} />
                  ) : (
                    <Shield className="w-12 h-12 text-trust-safe mb-2" strokeWidth={2.5} />
                  )}
                  
                  {/* Trust Score */}
                  <div className={`text-6xl font-bold tracking-tighter ${
                    status === 'danger' ? 'text-trust-danger' : 'text-foreground'
                  }`}>
                    {trustScore}
                  </div>
                  
                  {/* Status Label */}
                  <div className={`text-sm font-medium uppercase tracking-wider mt-1 ${
                    status === 'danger' ? 'text-trust-danger' : 'text-trust-safe'
                  }`}>
                    {status === 'danger' ? 'THREAT DETECTED' : 'Secure'}
                  </div>
                </motion.div>
              </div>
            </motion.div>
          )}
        </AnimatePresence>

        {/* Diagnostic Layer - 3D Cards */}
        {status !== 'scanning' && (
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
                        <div className={`text-xs ${
                          card.isSecure === false ? 'text-trust-danger' : 
                          card.isSecure === 'warning' ? 'text-trust-warning' : 
                          'text-muted-foreground'
                        }`}>
                          {card.status}
                        </div>
                      </div>
                    </div>
                    {card.isSecure === false ? (
                      <X className="w-5 h-5 text-trust-danger" />
                    ) : card.isSecure === 'warning' ? (
                      <AlertTriangle className="w-5 h-5 text-trust-warning" />
                    ) : (
                      <CheckCircle2 className="w-5 h-5 text-trust-safe" />
                    )}
                  </div>
                </div>
              </motion.div>
            ))}
          </div>
        )}

        {/* Action Zone - Neumorphic Button */}
        {status !== 'scanning' && (
          <motion.button
            className={`w-full py-4 text-base font-semibold uppercase tracking-wide rounded-xl transition-all duration-200 ${
              status === 'danger'
                ? 'bg-trust-danger text-foreground hover:bg-trust-danger/90'
                : 'neuro-button text-primary-foreground'
            }`}
            initial={{ y: 20, opacity: 0 }}
            animate={{ y: 0, opacity: 1 }}
            transition={{ duration: 0.6, ease: "easeOut", delay: 0.7 }}
            whileHover={{ scale: 1.02 }}
            whileTap={{ scale: 0.98 }}
          >
            {status === 'danger' ? 'GO BACK TO SAFETY' : 'Report Phishing'}
          </motion.button>
        )}
      </div>
    </div>
  );
};

export default TrustGuard;
export type { TrustGuardProps };
