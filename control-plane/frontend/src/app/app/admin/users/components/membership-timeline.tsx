import { format, formatDistanceToNow } from "date-fns";
import React, { RefObject, useEffect, useMemo, useRef, useState } from "react";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";
import { minutesToDHMString } from "@/lib/dhmUtils";
import { MembershipAdjustment } from "../types";
interface UserMembershipTimelineProps {
  adjustments: MembershipAdjustment[];
}
interface TimeSegmentProps {
  index: number;
  primaryCard: {
    content: React.ReactNode;
  };
  secondaryCard: {
    content: React.ReactNode;
  };
  totalSegments: number;
}
const TimeSegment: React.FC<TimeSegmentProps> = ({
  index,
  primaryCard,
  secondaryCard,
  totalSegments
}) => {
  const renderLine = index === 0 ? false : true;
  const circleRef = useRef<HTMLDivElement>(null);
  const parentRef = useRef<HTMLDivElement>(null);
  const primaryCardRef = useRef<HTMLDivElement>(null);
  const [primaryCardPosition, setPrimaryCardPosition] = useState({
    top: 0,
    left: 0
  });
  const secondaryCardRef = useRef<HTMLDivElement>(null);
  const [secondaryCardPosition, setSecondaryCardPosition] = useState({
    top: 0,
    left: 0
  });
  useEffect(() => {
    const updateCardPosition = (cardRef: RefObject<HTMLDivElement>, setCardPosition: ({
      top,
      left
    }: {
      top: number;
      left: number;
    }) => void, type: "primary" | "secondary") => {
      if (circleRef.current && parentRef.current && primaryCardRef.current) {
        const circleRect = circleRef.current.getBoundingClientRect();
        const parentRect = parentRef.current.getBoundingClientRect();
        // @ts-ignore
        const cardRect = cardRef.current.getBoundingClientRect();
        let cardEdge: "start" | "center" | "end" = "center";
        if (index === 0) {
          cardEdge = "start";
        } else if (index === totalSegments - 1) {
          cardEdge = "end";
        }
        let top = 0;
        if (cardEdge === "start") {
          top = circleRect.top - parentRect.top;
        } else if (cardEdge === "center") {
          top = circleRect.top - parentRect.top + circleRect.height / 2 - cardRect.height / 2;
        } else if (cardEdge === "end") {
          top = circleRect.top - parentRect.top + circleRect.height - cardRect.height;
        }
        let left = 0;
        if (type === "primary") {
          left = circleRect.left - parentRect.left + circleRect.width + 20;
        } else {
          left = circleRect.left - parentRect.left - cardRect.width - 20;
        }
        setCardPosition({
          top,
          left
        });
      }
    };
    updateCardPosition(primaryCardRef, setPrimaryCardPosition, "primary");
    updateCardPosition(secondaryCardRef, setSecondaryCardPosition, "secondary");
    const resizeObserver = new ResizeObserver(() => {
      updateCardPosition(primaryCardRef, setPrimaryCardPosition, "primary");
      updateCardPosition(secondaryCardRef, setSecondaryCardPosition, "secondary");
    });
    const observerRefValues: any[] = [];
    if (primaryCardRef.current) {
      resizeObserver.observe(primaryCardRef.current);
      observerRefValues.push(primaryCardRef.current);
    }
    if (secondaryCardRef.current) {
      resizeObserver.observe(secondaryCardRef.current);
      observerRefValues.push(secondaryCardRef.current);
    }
    return () => {
      observerRefValues.forEach((obj: any) => {
        resizeObserver.unobserve(obj);
      });
    };
  }, [index, totalSegments]);
  return <div ref={parentRef} className="relative" style={{
    opacity: index === 0 ? 1.0 : 0.82
  }}>
      {renderLine && <div className="relative left-[7px] top-0 h-24 w-0 border-r-2 border-zinc-800 dark:border-zinc-200" />}
      <div ref={circleRef} className="relative bottom-0 h-4 w-4 shrink-0 rounded-full border-2  border-zinc-800 bg-green-500 dark:border-zinc-200" />

      <div ref={primaryCardRef} className="absolute" style={{
      top: `${primaryCardPosition.top}px`,
      left: `${primaryCardPosition.left}px`
    }}>
        {primaryCard.content}
      </div>

      <div ref={secondaryCardRef} className="absolute" style={{
      top: `${secondaryCardPosition.top}px`,
      left: `${secondaryCardPosition.left}px`
    }}>
        {secondaryCard.content}
      </div>
    </div>;
};
export const MembershipTimeline: React.FC<UserMembershipTimelineProps> = ({
  adjustments
}) => {
  const sortedAdjustments = useMemo(() => [...adjustments].sort((a, b) => new Date(b.occurred_at).getTime() - new Date(a.occurred_at).getTime()), [adjustments]);
  function getCardTitle(adjustment: MembershipAdjustment) {
    if (adjustment.type === "license") {
      return "License activated";
    } else if (adjustment.type === "bulk") {
      return "Bulk Adjustment";
    } else if (adjustment.type === "license_deleted") {
      return "License deleted";
    } else if (adjustment.type === "admin_api") {
      return "Admin API Adjustment";
    }
    return "Adjustment";
  }
  function getCardDescription(adjustment: MembershipAdjustment) {
    if (adjustment.grants_lifetime_access) {
      return "+ Lifetime";
    }
    if (adjustment.revokes_lifetime_access) {
      return "- Lifetime";
    }
    if (adjustment.minutes !== null && adjustment.minutes !== 0) {
      const sign = adjustment.minutes > 0 ? "+" : "-";
      return `${sign} ${minutesToDHMString(Math.abs(adjustment.minutes))}`;
    }
    return "Adjustment applied";
  }
  function formatOccurredAt(adjustment: MembershipAdjustment) {
    const occurredAt = new Date(adjustment.occurred_at);
    return format(occurredAt, "MMM dd, yyyy");
  }
  function getDistanceToNow(adjustment: MembershipAdjustment) {
    const occurredAt = new Date(adjustment.occurred_at);
    const distanceToNow = formatDistanceToNow(occurredAt);
    return `${distanceToNow} ago`;
  }
  function renderPrimaryCardContent(adjustment: MembershipAdjustment) {
    const hasReason = adjustment.type === "bulk" && adjustment.reason && adjustment.reason.trim();
    return <div className="min-w-32">
        <h3 className="text-sm font-semibold">{getCardTitle(adjustment)}</h3>
        <p className="text-xs">{getCardDescription(adjustment)}</p>
        {hasReason && <Tooltip>
            <TooltipTrigger asChild>
              <p className="mt-1 max-w-32 cursor-help truncate text-xs text-neutral-500 dark:text-neutral-400">
                Reason: {adjustment.reason}
              </p>
            </TooltipTrigger>
            <TooltipContent>
              <p className="max-w-xs whitespace-pre-line">{adjustment.reason}</p>
            </TooltipContent>
          </Tooltip>}
      </div>;
  }
  return <TooltipProvider>
      <div className="flex min-h-8 flex-col items-center">
        {sortedAdjustments.map((adjustment, index) => <TimeSegment key={adjustment.id} index={index} totalSegments={sortedAdjustments.length} primaryCard={{
        content: renderPrimaryCardContent(adjustment)
      }} secondaryCard={{
        content: <div className="text-right">
                  <h3 className="text-xs font-semibold">{formatOccurredAt(adjustment)}</h3>
                  <p className="text-xs">{getDistanceToNow(adjustment)}</p>
                </div>
      }} />)}
      </div>
    </TooltipProvider>;
};
