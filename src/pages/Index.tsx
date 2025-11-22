import { useState } from "react";
import TrustGuard from "@/components/TrustGuard";
import { Button } from "@/components/ui/button";

const Index = () => {
  const [status, setStatus] = useState<'scanning' | 'safe' | 'danger'>('safe');

  return (
    <div className="min-h-screen flex flex-col items-center justify-center bg-background p-4 gap-6">
      <TrustGuard status={status} url="https://www.google.com/search?q=google.com" />
      
      {/* Demo Controls */}
      <div className="flex gap-3 glass-card p-4 rounded-lg">
        <Button 
          variant={status === 'scanning' ? 'default' : 'outline'} 
          onClick={() => setStatus('scanning')}
        >
          Scanning
        </Button>
        <Button 
          variant={status === 'safe' ? 'default' : 'outline'} 
          onClick={() => setStatus('safe')}
        >
          Safe
        </Button>
        <Button 
          variant={status === 'danger' ? 'default' : 'outline'} 
          onClick={() => setStatus('danger')}
        >
          Danger
        </Button>
      </div>
    </div>
  );
};

export default Index;
