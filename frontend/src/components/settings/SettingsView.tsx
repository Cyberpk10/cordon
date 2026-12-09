import { useAuth } from "../../auth/AuthContext";
import ApiKeysCard from "./ApiKeysCard";
import AutoQuarantinePanel from "./AutoQuarantinePanel";
import ForwardingAddressCard from "./ForwardingAddressCard";
import TakedownSettingsCard from "../takedown/TakedownSettingsCard";

export default function SettingsView() {
  const { user } = useAuth();

  if (!user) return null;

  return (
    <div className="flex flex-col gap-6">
      <ForwardingAddressCard forwardingAddress={user.forwarding_address} />
      <ApiKeysCard />
      <AutoQuarantinePanel />
      <TakedownSettingsCard />
    </div>
  );
}
